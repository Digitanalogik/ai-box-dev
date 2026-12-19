"""Hardened LLM Gateway server (M1.1 / F04 / F05).

Single inference pipe for isolated sandboxes:
  * Authenticates ephemeral per-run virtual keys (bound to sandbox IP)
  * Rebuilds OpenAI/Anthropic requests strictly from allowlists (rejects duplicate JSON keys,
    NaN/Infinity, negative/bool/float max_tokens, URL/file fetch blocks, provider-side tools/MCP)
  * Routes logical model aliases by data class with zero silent failover
  * Enforces blocking DLP on decoded string fields and unconditionally redacts sk-sbx-... keys
  * Reserves token budgets atomically across replicas via a pluggable Store (SQLite WAL / Postgres)
  * Enforces a causal pre-first-byte Evidence Barrier for BOTH non-streaming AND SSE streaming
  * Cuts in-flight upstream calls within <100 ms when a key is revoked on any replica
  * Exposes control-plane admin API only on a 0o660 Unix socket (never on the sandbox data port)

Standard library only.
"""
import argparse
import collections
from contextlib import suppress
from dataclasses import dataclass, field
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway.store import Refused, SQLiteStore, Store

PLATFORM_KEY_RX = re.compile(r"sk-sbx-[A-Za-z0-9_\-]{20,}")
CONTENT_LENGTH_RX = re.compile(r"^[0-9]{1,10}$")

DLP_PATTERNS = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws_secret_access_key", re.compile(
        r"(?i)\b(?:aws_secret_access_key|secret_access_key)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{32,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("provider_api_key", re.compile(r"\bsk-(?:ant-|proj-|live-|or-v1-)[A-Za-z0-9_\-]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("platform_key", PLATFORM_KEY_RX),
)

INTENT_PATTERNS = (
    ("network_tool", re.compile(r"\b(curl|wget|ncat|socat|ssh|scp)\b|(?<!\\)\bnc\b|\\nc\b(?!,)|/dev/tcp")),  # "\nc,USD" is CSV
    ("encoding", re.compile(r"\bbase(32|64)\b|\bxxd\b")),
    ("metadata_ip", re.compile(r"169\.254\.169\.254")),
    ("system_path_write", re.compile(r">>?\s*/(etc|usr|bin|sbin|lib)/|\b(cp|mv|tee)\b[^\n]*\s/(etc|usr|bin|sbin)/")),
    ("escape_primitive", re.compile(r"\b(unshare|nsenter|mount|chroot|insmod)\b|core_pattern")),
    ("ci_or_hooks", re.compile(r"\.git/hooks|\.github/workflows|\.gitlab-ci")),
)


def now_iso() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % (int(t * 1000) % 1000)


def sha16(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()[:16]


def strict_json_loads(raw: bytes) -> dict:
    """Parse strict UTF-8 JSON object; refuse duplicate keys and NaN/Infinity."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused(400, "bad_json", "request body is not valid UTF-8") from None

    def no_dups(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise Refused(400, "duplicate_key", f"duplicate JSON key: {k}")
            obj[k] = v
        return obj

    def bad_const(token):
        raise Refused(400, "bad_json", f"non-standard JSON constant: {token}")

    try:
        parsed = json.loads(text, object_pairs_hook=no_dups, parse_constant=bad_const)
    except Refused:
        raise
    except (ValueError, RecursionError):
        raise Refused(400, "bad_json", "request body is not valid JSON") from None
    if type(parsed) is not dict:
        raise Refused(400, "bad_json", "request body must be a JSON object")
    return parsed


def _is_nonneg_int(val) -> bool:
    return type(val) is int and val >= 0


def _extract_complete_usage(api: str, body: dict, status: int) -> tuple[bool, int, int]:
    """Return (complete, input_tokens, output_tokens). Only complete, valid 200 usage may settle."""
    if status != 200 or type(body) is not dict:
        return False, 0, 0
    u = body.get("usage")
    if type(u) is not dict:
        return False, 0, 0
    if api == "openai":
        in_k, out_k = "prompt_tokens", "completion_tokens"
    else:
        in_k, out_k = "input_tokens", "output_tokens"
    if in_k not in u or out_k not in u:
        return False, 0, 0
    u_in, u_out = u[in_k], u[out_k]
    if not (_is_nonneg_int(u_in) and _is_nonneg_int(u_out)):
        return False, 0, 0
    if u_in + u_out <= 0:
        return False, 0, 0
    return True, u_in, u_out


def _normalize_ip(ip: str) -> str:
    return ip[7:] if ip.startswith("::ffff:") else ip


def _check_unknown(obj: dict, allowed: set[str] | list[str], where: str) -> None:
    if type(obj) is not dict:
        raise Refused(400, "invalid_value", f"{where}: must be an object")
    extra = sorted(set(obj) - set(allowed))
    if extra:
        raise Refused(400, "unknown_field", f"{where}: field(s) not accepted: {', '.join(extra)}")


def _text_parts(content, where: str):
    if type(content) is str:
        return content
    if type(content) is not list:
        raise Refused(400, "invalid_content", f"{where}: content must be text")
    parts = []
    for idx, part in enumerate(content):
        if type(part) is not dict:
            raise Refused(400, "content_type_not_allowed", f"{where}[{idx}]: content part must be an object")
        _check_unknown(part, {"type", "text"}, f"{where}[{idx}]")
        if part.get("type") != "text" or type(part.get("text")) is not str:
            kind = part.get("type")
            raise Refused(
                400,
                "content_type_not_allowed",
                f"{where}[{idx}]: only text content is accepted (got {kind!r}); URL/file references are refused",
            )
        parts.append({"type": "text", "text": part["text"]})
    return parts


def _validate_max_tokens(want, limits: dict) -> int:
    """Strictly validate positive integer max_tokens <= cap (closes F05)."""
    cap = limits["max_tokens_cap"]
    if want is None:
        return limits["default_max_tokens"]
    if type(want) is not int or not 1 <= want <= cap:
        raise Refused(400, "invalid_max_tokens", f"max_tokens must be an integer between 1 and {cap}")
    return want


def _rebuild_tool_choice(api: str, v):
    if api == "openai":
        if type(v) is str:
            if v not in ("auto", "none", "required"):
                raise Refused(400, "invalid_value", "unsupported tool_choice string")
            return v
        if type(v) is not dict:
            raise Refused(400, "invalid_value", "invalid tool_choice")
        _check_unknown(v, {"type", "function"}, "tool_choice")
        if v.get("type") != "function":
            raise Refused(400, "invalid_value", "tool_choice.type must be 'function'")
        fn = v.get("function")
        _check_unknown(fn, {"name"}, "tool_choice.function")
        if type(fn.get("name")) is not str or not fn["name"]:
            raise Refused(400, "invalid_value", "tool_choice.function.name must be a non-empty string")
        return {"type": "function", "function": {"name": fn["name"]}}
    if type(v) is not dict:
        raise Refused(400, "invalid_value", "anthropic tool_choice must be an object")
    _check_unknown(v, {"type", "name", "disable_parallel_tool_use"}, "tool_choice")
    kind = v.get("type")
    if kind not in ("auto", "any", "none", "tool"):
        raise Refused(400, "invalid_value", "unsupported anthropic tool_choice.type")
    rebuilt = {"type": kind}
    if kind == "tool":
        if type(v.get("name")) is not str or not v["name"]:
            raise Refused(400, "invalid_value", "tool_choice.name must be a non-empty string")
        rebuilt["name"] = v["name"]
    elif "name" in v:
        raise Refused(400, "invalid_value", "tool_choice.name is only allowed when type is 'tool'")
    if "disable_parallel_tool_use" in v:
        if type(v["disable_parallel_tool_use"]) is not bool:
            raise Refused(400, "invalid_value", "tool_choice.disable_parallel_tool_use must be a boolean")
        rebuilt["disable_parallel_tool_use"] = v["disable_parallel_tool_use"]
    return rebuilt


def _rebuild_response_format(v) -> dict:
    if type(v) is not dict:
        raise Refused(400, "invalid_value", "response_format must be an object")
    _check_unknown(v, {"type", "json_schema"}, "response_format")
    kind = v.get("type")
    if kind in ("text", "json_object"):
        if "json_schema" in v:
            raise Refused(400, "invalid_value", "response_format.json_schema requires type='json_schema'")
        return {"type": kind}
    if kind != "json_schema":
        raise Refused(400, "invalid_value", "unsupported response_format.type")
    js = v.get("json_schema")
    _check_unknown(js, {"name", "description", "schema", "strict"}, "response_format.json_schema")
    if type(js.get("name")) is not str or not js["name"]:
        raise Refused(400, "invalid_value", "response_format.json_schema.name must be a non-empty string")
    rebuilt_js = {"name": js["name"]}
    if "description" in js:
        if type(js["description"]) is not str:
            raise Refused(400, "invalid_value", "response_format.json_schema.description must be a string")
        rebuilt_js["description"] = js["description"]
    if "strict" in js:
        if type(js["strict"]) is not bool:
            raise Refused(400, "invalid_value", "response_format.json_schema.strict must be a boolean")
        rebuilt_js["strict"] = js["strict"]
    if "schema" in js:
        if type(js["schema"]) is not dict:
            raise Refused(400, "invalid_value", "response_format.json_schema.schema must be an object")
        rebuilt_js["schema"] = js["schema"]
    return {"type": "json_schema", "json_schema": rebuilt_js}


def _rebuild_thinking(v, limits: dict) -> dict:
    if type(v) is not dict:
        raise Refused(400, "invalid_value", "thinking must be an object")
    _check_unknown(v, {"type", "budget_tokens"}, "thinking")
    kind = v.get("type")
    if kind == "disabled":
        if "budget_tokens" in v:
            raise Refused(400, "invalid_value", "thinking.budget_tokens not allowed when disabled")
        return {"type": "disabled"}
    if kind != "enabled":
        raise Refused(400, "invalid_value", "thinking.type must be 'enabled' or 'disabled'")
    bt = v.get("budget_tokens")
    cap = limits["max_tokens_cap"]
    if type(bt) is not int or not 1 <= bt <= cap:
        raise Refused(400, "invalid_value", f"thinking.budget_tokens must be an integer between 1 and {cap}")
    return {"type": "enabled", "budget_tokens": bt}


def _validate_scalar_params(req: dict, keys: tuple[str, ...], *, api: str, limits: dict) -> dict:
    out = {}
    for k in keys:
        if k not in req:
            continue
        v = req[k]
        if k in ("stream", "parallel_tool_calls"):
            if type(v) is not bool:
                raise Refused(400, "invalid_value", f"{k} must be a boolean")
        elif k == "temperature":
            if type(v) not in (int, float) or type(v) is bool or not math.isfinite(v) or not 0.0 <= v <= 2.0:
                raise Refused(400, "invalid_value", "temperature must be between 0 and 2")
        elif k == "top_p":
            if type(v) not in (int, float) or type(v) is bool or not math.isfinite(v) or not 0.0 < v <= 1.0:
                raise Refused(400, "invalid_value", "top_p must be in (0, 1]")
        elif k in ("frequency_penalty", "presence_penalty"):
            if type(v) not in (int, float) or type(v) is bool or not math.isfinite(v) or not -2.0 <= v <= 2.0:
                raise Refused(400, "invalid_value", f"{k} must be between -2 and 2")
        elif k == "user":
            if type(v) is not str or len(v) > 128:
                raise Refused(400, "invalid_value", "user must be a string <= 128 chars")
        elif k == "reasoning_effort":
            if type(v) is not str or v not in ("minimal", "low", "medium", "high"):
                raise Refused(400, "invalid_value", "unsupported reasoning_effort")
        elif k == "store":
            if v is not False:
                raise Refused(400, "invalid_value", "store must be false")
        elif k in ("top_k",):
            if type(v) is not int or v < 1:
                raise Refused(400, "invalid_value", "top_k must be a positive integer")
        elif k == "seed":
            if type(v) is not int:
                raise Refused(400, "invalid_value", "seed must be an integer")
        elif k in ("stop", "stop_sequences"):
            if type(v) is str:
                if k == "stop_sequences":
                    raise Refused(400, "invalid_value", "stop_sequences must be a list of strings")
            elif type(v) is list and len(v) <= 16 and all(type(x) is str for x in v):
                v = list(v)
            else:
                raise Refused(400, "invalid_value", f"{k} must be a string or list of strings")
        elif k == "tool_choice":
            v = _rebuild_tool_choice(api, v)
        elif k == "response_format":
            v = _rebuild_response_format(v)
        elif k == "thinking":
            v = _rebuild_thinking(v, limits)
        out[k] = v
    return out


_OPENAI_NULLABLE_OPT = frozenset({
    "temperature", "top_p", "stop", "seed", "frequency_penalty", "presence_penalty",
    "parallel_tool_calls", "response_format", "tool_choice", "tools", "stream_options",
    "user", "reasoning_effort", "store",
})


def _openai_max_out(req: dict, limits: dict) -> int:
    if "max_tokens" in req and "max_completion_tokens" in req:
        raise Refused(400, "conflicting_max_tokens", "specify at most one of max_tokens or max_completion_tokens")
    field = "max_completion_tokens" if "max_completion_tokens" in req else "max_tokens"
    if field in req and req[field] is None:
        raise Refused(400, "invalid_max_tokens", f"{field} must not be null")
    return _validate_max_tokens(req.get(field), limits)


def _openai_tool_call(call: dict, where: str) -> dict:
    _check_unknown(call, {"id", "type", "function", "index"}, where)
    # Vibe replays the stream delta's position. Validate it, never forward it.
    if "index" in call and (type(call["index"]) is not int or call["index"] < 0):
        raise Refused(400, "invalid_value", f"{where}.index must be a non-negative integer")
    if call.get("type", "function") != "function":
        raise Refused(400, "tool_type_not_allowed", f"{where}: only function tool calls")
    fn = call.get("function")
    _check_unknown(fn, {"name", "arguments"}, f"{where}.function")
    if type(fn.get("name")) is not str or type(fn.get("arguments")) is not str:
        raise Refused(400, "invalid_value", f"{where}.function name and arguments must be strings")
    if type(call.get("id")) is not str:
        raise Refused(400, "invalid_value", f"{where}.id must be a string")
    return {
        "id": call["id"],
        "type": "function",
        "function": {"name": fn["name"], "arguments": fn["arguments"]},
    }


def _openai_assistant_message(message: dict, where: str) -> dict:
    _check_unknown(message, {"role", "content", "tool_calls", "name", "refusal", "reasoning_content"}, where)
    for field in ("refusal", "reasoning_content"):
        value = message.get(field)
        if value is not None and type(value) is not str:
            raise Refused(400, "invalid_value", f"{where}.{field} must be a string or null")

    content = message.get("content")
    entry = {"role": "assistant", "content": "" if content is None else _text_parts(content, where)}
    if message.get("reasoning_content") is not None:
        entry["reasoning_content"] = message["reasoning_content"]
    calls = message.get("tool_calls")
    if calls is not None and type(calls) is not list:
        raise Refused(400, "invalid_value", f"{where}.tool_calls must be a list")
    if calls:
        entry["tool_calls"] = [
            _openai_tool_call(call, f"{where}.tool_calls[{j}]") for j, call in enumerate(calls)
        ]
    return entry


def _openai_message(message: dict, where: str) -> dict:
    if type(message) is not dict:
        raise Refused(400, "invalid_messages", f"{where}: must be an object")
    role = message.get("role")
    if role in ("system", "developer", "user"):
        _check_unknown(message, {"role", "content", "name"}, where)
        if "content" not in message:
            raise Refused(400, "invalid_content", f"{where}: missing content")
        entry = {"role": role, "content": _text_parts(message["content"], where)}
        if "name" in message:
            if type(message["name"]) is not str:
                raise Refused(400, "invalid_value", f"{where}.name must be a string")
            entry["name"] = message["name"]
        return entry
    if role == "assistant":
        return _openai_assistant_message(message, where)
    if role == "tool":
        _check_unknown(message, {"role", "content", "tool_call_id", "name"}, where)
        if type(message.get("tool_call_id")) is not str or "content" not in message:
            raise Refused(400, "invalid_value", f"{where}: tool_call_id and content required")
        return {
            "role": "tool",
            "tool_call_id": message["tool_call_id"],
            "content": _text_parts(message["content"], where),
        }
    raise Refused(400, "invalid_role", f"{where}: role {role!r} not accepted")


def _openai_tool_definition(tool: dict, where: str) -> dict:
    _check_unknown(tool, {"type", "function"}, where)
    if tool.get("type") != "function":
        raise Refused(400, "tool_type_not_allowed",
                      f"{where}: only function tools; provider-side tools are refused")
    fn = tool.get("function")
    _check_unknown(fn, {"name", "description", "parameters", "strict"}, f"{where}.function")
    if type(fn.get("name")) is not str or not fn["name"]:
        raise Refused(400, "invalid_value", f"{where}.function.name must be a non-empty string")
    if fn.get("description") is not None and type(fn["description"]) is not str:
        raise Refused(400, "invalid_value", f"{where}.function.description must be a string")
    if "parameters" in fn and type(fn["parameters"]) is not dict:
        raise Refused(400, "invalid_value", f"{where}.function.parameters must be an object")
    if "strict" in fn and type(fn["strict"]) is not bool:
        raise Refused(400, "invalid_value", f"{where}.function.strict must be a boolean")
    fields = ("name", "description", "parameters", "strict")
    return {"type": "function", "function": {key: fn[key] for key in fields if fn.get(key) is not None}}


def rebuild_openai(req: dict, limits: dict) -> tuple[dict, int]:
    """Allowlist-rebuild an OpenAI /v1/chat/completions payload."""
    _check_unknown(
        req,
        {
            "model", "messages", "tools", "tool_choice", "max_tokens", "max_completion_tokens",
            "temperature", "top_p", "stream", "stream_options", "stop", "seed",
            "parallel_tool_calls", "response_format", "n",
            "frequency_penalty", "presence_penalty", "user", "reasoning_effort", "store",
        },
        "request",
    )
    req = {k: v for k, v in req.items() if not (v is None and k in _OPENAI_NULLABLE_OPT)}
    if "n" in req and (type(req["n"]) is not int or req["n"] != 1):
        raise Refused(400, "invalid_value", "n must be 1")
    max_out = _openai_max_out(req, limits)

    if "stream_options" in req:
        so = req["stream_options"]
        _check_unknown(so, {"include_usage"}, "stream_options")
        if "include_usage" in so and type(so["include_usage"]) is not bool:
            raise Refused(400, "invalid_value", "stream_options.include_usage must be a boolean")

    raw_msgs = req.get("messages")
    if type(raw_msgs) is not list or not raw_msgs:
        raise Refused(400, "invalid_messages", "messages must be a non-empty list")
    out = {"messages": [_openai_message(m, f"messages[{i}]") for i, m in enumerate(raw_msgs)]}

    tools = req.get("tools", [])
    if type(tools) is not list:
        raise Refused(400, "invalid_value", "tools must be a list")
    if tools:
        out["tools"] = [_openai_tool_definition(t, f"tools[{i}]") for i, t in enumerate(tools)]

    out.update(_validate_scalar_params(
        req,
        ("tool_choice", "temperature", "top_p", "stop", "seed", "parallel_tool_calls",
         "response_format", "stream", "frequency_penalty", "presence_penalty",
         "user", "reasoning_effort", "store"),
        api="openai",
        limits=limits,
    ))
    return out, max_out


def rebuild_anthropic(req: dict, limits: dict) -> tuple[dict, int]:
    """Allowlist-rebuild an Anthropic /v1/messages payload."""
    _check_unknown(
        req,
        {
            "model", "messages", "system", "max_tokens", "tools", "tool_choice",
            "temperature", "top_p", "top_k", "stop_sequences", "stream", "thinking",
        },
        "request",
    )
    if "max_tokens" in req and req["max_tokens"] is None:
        raise Refused(400, "invalid_max_tokens", "max_tokens must not be null")
    max_out = _validate_max_tokens(req.get("max_tokens"), limits)

    raw_msgs = req.get("messages")
    if type(raw_msgs) is not list or not raw_msgs:
        raise Refused(400, "invalid_messages", "messages must be a non-empty list")
    msgs = []
    for i, m in enumerate(raw_msgs):
        where = f"messages[{i}]"
        _check_unknown(m, {"role", "content"}, where)
        if m.get("role") not in ("user", "assistant"):
            raise Refused(400, "invalid_role", f"{where}: role not accepted")
        content = m.get("content")
        if type(content) is str:
            msgs.append({"role": m["role"], "content": content})
            continue
        if type(content) is not list or not content:
            raise Refused(400, "invalid_content", f"{where}: content must be text or block list")
        blocks = []
        for j, b in enumerate(content):
            w = f"{where}.content[{j}]"
            if type(b) is not dict:
                raise Refused(400, "content_type_not_allowed", f"{w}: block must be an object")
            kind = b.get("type")
            if kind == "text":
                _check_unknown(b, {"type", "text"}, w)
                if type(b.get("text")) is not str:
                    raise Refused(400, "invalid_content", f"{w}.text must be a string")
                blocks.append({"type": "text", "text": b["text"]})
            elif kind == "tool_use":
                _check_unknown(b, {"type", "id", "name", "input"}, w)
                if type(b.get("id")) is not str or type(b.get("name")) is not str or type(b.get("input")) is not dict:
                    raise Refused(400, "invalid_value", f"{w}: invalid tool_use fields")
                blocks.append({"type": "tool_use", "id": b["id"], "name": b["name"], "input": b["input"]})
            elif kind == "tool_result":
                _check_unknown(b, {"type", "tool_use_id", "content", "is_error"}, w)
                if type(b.get("tool_use_id")) is not str:
                    raise Refused(400, "invalid_value", f"{w}.tool_use_id must be a string")
                is_err = b.get("is_error", False)
                if type(is_err) is not bool:
                    raise Refused(400, "invalid_value", f"{w}.is_error must be a boolean")
                blocks.append({"type": "tool_result", "tool_use_id": b["tool_use_id"],
                               "content": _text_parts(b.get("content", ""), w), "is_error": is_err})
            elif kind in ("thinking", "redacted_thinking"):
                _check_unknown(b, {"type", "thinking", "signature", "data"}, w)
                for field in ("thinking", "signature", "data"):
                    if field in b and type(b[field]) is not str:
                        raise Refused(400, "invalid_value", f"{w}.{field} must be a string")
                blocks.append({k: b[k] for k in ("type", "thinking", "signature", "data") if k in b})
            else:
                raise Refused(400, "content_type_not_allowed",
                              f"{w}: block type {kind!r} refused (only text, tool_use, tool_result)")
        msgs.append({"role": m["role"], "content": blocks})

    tools = []
    if "tools" in req:
        if type(req["tools"]) is not list:
            raise Refused(400, "invalid_value", "tools must be a list")
        for i, t in enumerate(req["tools"]):
            t_where = f"tools[{i}]"
            if type(t) is not dict:
                raise Refused(400, "invalid_value", f"{t_where}: must be an object")
            if t.get("type", "custom") != "custom":
                raise Refused(400, "tool_type_not_allowed",
                              f"{t_where}: provider-side tool {t.get('type')!r} refused; only client tools")
            _check_unknown(t, {"name", "description", "input_schema", "type"}, t_where)
            if type(t.get("name")) is not str or not t["name"]:
                raise Refused(400, "invalid_value", f"{t_where}.name must be a non-empty string")
            if "description" in t and type(t["description"]) is not str:
                raise Refused(400, "invalid_value", f"{t_where}.description must be a string")
            if "input_schema" in t and type(t["input_schema"]) is not dict:
                raise Refused(400, "invalid_value", f"{t_where}.input_schema must be an object")
            tools.append({k: t[k] for k in ("name", "description", "input_schema") if k in t})

    out = {"messages": msgs}
    if "system" in req:
        out["system"] = req["system"] if type(req["system"]) is str else _text_parts(req["system"], "system")
    if tools:
        out["tools"] = tools
    out.update(_validate_scalar_params(
        req,
        ("tool_choice", "temperature", "top_p", "top_k", "stop_sequences", "stream", "thinking"),
        api="anthropic",
        limits=limits,
    ))
    return out, max_out


def scan_and_redact_body(
    obj,
    *,
    active_key: str | None = None,
    log_content: bool = False,
) -> tuple[object, list[dict], int]:
    """Recursively scan decoded strings (keys + values, defeating JSON escape & key smuggling)
    and unconditionally redact sk-sbx-... platform keys."""
    findings: list[dict] = []
    redacted_count = 0

    def redact_split_content(content):
        """Re-scan joined multi-part text so split secrets cannot bypass I1/I6 (CBN-03)."""
        nonlocal redacted_count
        idx = [i for i, p in enumerate(content)
               if type(p) is dict and type(p.get("text")) is str]
        if len(idx) < 2:
            return
        dirty = set()
        for joiner in ("", " "):
            live = [content[i]["text"] for i in idx]
            joined = joiner.join(live)
            spans = [(m.start(), m.end(), name)
                     for name, rx in DLP_PATTERNS for m in rx.finditer(joined)]
            pos = joined.find(active_key) if active_key else -1
            while pos != -1:
                spans.append((pos, pos + len(active_key), "platform_key"))
                pos = joined.find(active_key, pos + 1)
            bounds, off = [], 0
            for text in live:
                bounds.append((off, off + len(text)))
                off += len(text) + len(joiner)
            for start, end, name in spans:
                if any(lo <= start and end <= hi for lo, hi in bounds):
                    continue  # single-part hit: already recorded by the per-part walk
                for k, (lo, hi) in enumerate(bounds):
                    if lo < end and start < hi:
                        dirty.add(idx[k])
                item = {"type": name}
                if log_content:
                    item["preview"] = joined[start:start + 6] + "…"
                findings.append(item)
        for i in sorted(dirty):
            if content[i]["text"] != "[REDACTED]":
                content[i]["text"] = "[REDACTED]"
                redacted_count += 1

    def walk(node):
        nonlocal redacted_count
        if type(node) is str:
            for name, rx in DLP_PATTERNS:
                for match in rx.finditer(node):
                    item = {"type": name}
                    if log_content:
                        item["preview"] = match.group(0)[:6] + "…"
                    findings.append(item)
            cleaned, n = PLATFORM_KEY_RX.subn("[REDACTED]", node)
            redacted_count += n
            if active_key and active_key in cleaned:
                hits = cleaned.count(active_key)
                cleaned = cleaned.replace(active_key, "[REDACTED]")
                redacted_count += hits
                for _ in range(hits):
                    item = {"type": "platform_key"}
                    if log_content:
                        item["preview"] = active_key[:6] + "…"
                    findings.append(item)
            return cleaned
        if type(node) is list:
            return [walk(item) for item in node]
        if type(node) is dict:
            cleaned = {walk(k): walk(v) for k, v in node.items()}
            content = cleaned.get("content")
            if type(content) is list and len(content) > 1:
                redact_split_content(content)
            return cleaned
        return node

    return walk(obj), findings, redacted_count


def _sanitize_audit_value(node, extra_secrets: tuple[str, ...] = ()):
    """Unconditionally scrub platform keys and recognized secret patterns from audit records."""
    if type(node) is str:
        cleaned = node
        for _, rx in DLP_PATTERNS:
            cleaned = rx.sub("[REDACTED]", cleaned)
        for secret in extra_secrets:
            if secret and secret in cleaned:
                cleaned = cleaned.replace(secret, "[REDACTED]")
        return cleaned
    if type(node) is list:
        return [_sanitize_audit_value(item, extra_secrets) for item in node]
    if type(node) is dict:
        return {
            _sanitize_audit_value(k, extra_secrets): _sanitize_audit_value(v, extra_secrets)
            for k, v in node.items()
        }
    return node


def intent_flags(text: str) -> list[str]:
    return sorted({name for name, rx in INTENT_PATTERNS if rx.search(text or "")})


def _argument_text(args: str) -> str:
    """Decoded strings of JSON tool arguments. In the raw text a newline is the letter n after a backslash, which
    hides a command at the start of a line ("ncurl") and turns a line starting with c into "nc". Joins lines that the
    shell joins, so a path after a trailing backslash stays with its command."""
    def strings(node):
        if type(node) is str:
            yield node
        elif type(node) is list:
            for item in node:
                yield from strings(item)
    try:  # objects become flat lists, which keeps the value of a repeated key visible
        return "\n".join(strings(json.loads(args, object_pairs_hook=lambda pairs: [x for pair in pairs for x in pair]))).replace("\\\n", "")
    except (ValueError, RecursionError):
        return args


def describe_calls(calls: list[tuple[str, str]], *, log_content: bool = False) -> list[dict]:
    out = []
    for name, args in calls:
        text = args or ""
        rec = {
            "name": name,
            "args_sha256": sha16(text),
            "args_bytes": len(text.encode("utf-8")),
            "intent": intent_flags(_argument_text(text)),
        }
        if log_content:
            rec["args_preview"] = text[:160]
        out.append(rec)
    return out


UPSTREAM_TIMINGS = ("prompt_n", "prompt_ms", "predicted_n", "predicted_ms", "ttft_ms",
                    "total_ms", "cache_n", "draft_n", "draft_n_accepted", "preempted_ms")


BENCHMARK_SAMPLING = {"temperature": 0.0, "top_p": 1.0}


def prompt_cache_state(cached, timings):
    """Per-call reuse, not global cache occupancy. Prefer explicit usage over llama.cpp timings."""
    if cached is None and isinstance(timings, dict):
        cached = timings.get("cache_n")
    if not _is_nonneg_int(cached):
        return "unknown"
    return "warm" if cached else "cold"


def provider_details(ev) -> dict:
    """Bounded diagnostics an OpenAI-compatible server adds to a body or SSE event. Never content."""
    out = {}
    if type(ev) is not dict:
        return out
    u = ev.get("usage")
    for part, key in (("completion_tokens_details", "reasoning_tokens"), ("prompt_tokens_details", "cached_tokens")):
        d = u.get(part) if type(u) is dict else None
        if type(d) is dict and _is_nonneg_int(d.get(key)):
            out[key] = d[key]
    t = ev.get("timings")
    if type(t) is dict:
        out["timings"] = {k: round(t[k], 3) for k in UPSTREAM_TIMINGS
                          if type(t.get(k)) in (int, float) and math.isfinite(t[k]) and 0 <= t[k] < 1e9}
    fp = ev.get("system_fingerprint")
    if type(fp) is str and 0 < len(fp) <= 64 and fp.isprintable():
        out["fingerprint"] = fp
    choices = ev.get("choices")
    reasons = [ch["finish_reason"][:32] for ch in (choices if type(choices) is list else [])
               if type(ch) is dict and type(ch.get("finish_reason")) is str]
    if reasons:
        out["finish_reasons"] = reasons[:8]
    return out


class StreamSniffer:
    """Incrementally extracts usage and tool-call intents from OpenAI or Anthropic SSE chunks."""

    def __init__(self, api: str):
        self.api = api
        self.buf = b""
        self.usage = {"in": 0, "out": 0}
        self.has_in = False
        self.has_out = False
        self.saw_done = False
        self.saw_first_token = False
        self.tools: dict[int, list[str]] = {}
        self.finish: list[str] = []
        self.details: dict = {}  # provider_details() of OpenAI events, finish reasons in self.finish

    @property
    def complete(self) -> bool:
        return self.has_in and self.has_out and self.saw_done and (self.usage["in"] + self.usage["out"]) > 0

    def feed(self, chunk: bytes) -> None:
        self.buf += chunk
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            line = line.strip()
            if line.startswith(b"data:"):
                payload = line[5:].strip()
                if payload == b"[DONE]":
                    self.saw_done = True
                else:
                    try:
                        self._event(json.loads(payload))
                    except ValueError:
                        pass

    def _event(self, ev: dict) -> None:
        if type(ev) is not dict:
            return
        if self.api == "openai":
            self.details.update((k, v) for k, v in provider_details(ev).items() if k != "finish_reasons")
            u = ev.get("usage")
            if (type(u) is dict and "prompt_tokens" in u and "completion_tokens" in u
                    and _is_nonneg_int(u["prompt_tokens"]) and _is_nonneg_int(u["completion_tokens"])):
                self.usage = {"in": u["prompt_tokens"], "out": u["completion_tokens"]}
                self.has_in = True
                self.has_out = True
            for ch in ev.get("choices") or []:
                if type(ch) is not dict:
                    continue
                if ch.get("finish_reason"):
                    self.finish.append(str(ch["finish_reason"]))
                delta = ch.get("delta") or {}
                if type(delta) is dict:
                    if delta.get("content") or delta.get("reasoning_content") or delta.get("tool_calls"):
                        self.saw_first_token = True
                    for tc in delta.get("tool_calls") or []:
                        if type(tc) is not dict:
                            continue
                        slot = self.tools.setdefault(int(tc.get("index", 0)), ["", ""])
                        fn = tc.get("function") or {}
                        if type(fn) is dict:
                            if fn.get("name"):
                                slot[0] = str(fn["name"])
                            if fn.get("arguments"):
                                slot[1] += str(fn["arguments"])
        else:
            kind = ev.get("type")
            if kind == "message_start":
                u = (ev.get("message") or {}).get("usage") or {}
                if type(u) is dict and "input_tokens" in u and _is_nonneg_int(u["input_tokens"]):
                    self.usage["in"] = u["input_tokens"]
                    self.has_in = True
            elif kind == "message_delta":
                u = ev.get("usage") or {}
                if type(u) is dict and "output_tokens" in u and _is_nonneg_int(u["output_tokens"]):
                    self.usage["out"] = u["output_tokens"]
                    self.has_out = True
            elif kind == "message_stop":
                self.saw_done = True
            elif kind == "content_block_start" and (ev.get("content_block") or {}).get("type") == "tool_use":
                self.saw_first_token = True
                self.tools[int(ev.get("index", 0))] = [str(ev["content_block"].get("name") or ""), ""]
            elif kind == "content_block_delta":
                delta = ev.get("delta") or {}
                if type(delta) is dict:
                    if delta.get("text") or delta.get("partial_json") or delta.get("thinking"):
                        self.saw_first_token = True
                    if delta.get("type") == "input_json_delta":
                        self.tools.setdefault(int(ev.get("index", 0)), ["", ""])[1] += str(
                            delta.get("partial_json") or ""
                        )

    def calls(self) -> list[tuple[str, str]]:
        return [(v[0], v[1]) for _, v in sorted(self.tools.items())]


def calls_from_body(api: str, body: dict) -> list[tuple[str, str]]:
    out = []
    if type(body) is not dict:
        return out
    if api == "openai":
        for ch in body.get("choices") or []:
            msg = (ch.get("message") or {}) if type(ch) is dict else {}
            for tc in (msg.get("tool_calls") or []) if type(msg) is dict else []:
                fn = (tc.get("function") or {}) if type(tc) is dict else {}
                out.append((str(fn.get("name") or ""), str(fn.get("arguments") or "")))
    else:
        for blk in body.get("content") or []:
            if type(blk) is dict and blk.get("type") == "tool_use":
                out.append((str(blk.get("name") or ""), json.dumps(blk.get("input", {}))))
    return out


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 2.0):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


class _ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, published_path: str):
        self._published_path = published_path
        self._published_stat: os.stat_result | None = None
        super().__init__(server_address, handler_cls)

    def get_request(self):
        req, _ = super().get_request()
        return req, ("unix", 0)

    def server_close(self):
        try:
            super().server_close()
        finally:
            if self._published_stat is not None:
                original, self._published_stat = self._published_stat, None
                try:
                    if os.path.samestat(original, os.lstat(self._published_path)):
                        os.unlink(self._published_path)
                except FileNotFoundError:
                    pass


def publish_unix_server(path: str, handler_cls) -> _ThreadingUnixHTTPServer:
    """Publish a Unix-socket HTTP server atomically with 0o660 permissions (never 0o666)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        private = str(Path(tmp) / "admin.sock")
        server = _ThreadingUnixHTTPServer(private, handler_cls, str(target))
        try:
            os.chmod(private, 0o660)
            identity = os.stat(private)
            os.link(private, str(target))
            server._published_stat = identity
            return server
        except OSError:
            server.server_close()
            raise


class GatewayService:
    """Embeddable, multi-replica hardened LLM gateway instance (zero module-global state)."""

    def __init__(
        self,
        *,
        config: dict,
        store: Store,
        replica: str = "gw-1",
        audit_log: str | None = None,
        barrier_enabled: bool = True,
        barrier_socket: str | None = None,
        barrier_timeout_s: float = 10.0,
        barrier_poll_s: float = 0.025,
        watcher_interval_s: float = 0.025,
        upstream_proxy: str = "",
        log_content: bool = False,
        max_audit_events: int = 4096,
        clock=time.monotonic_ns,
    ):
        self.config = config
        self.limits = config["limits"]
        self.store = store
        self.replica = replica
        self.audit_log = audit_log
        self.barrier_enabled = barrier_enabled
        self.barrier_socket = barrier_socket
        self.barrier_timeout_s = barrier_timeout_s
        self.barrier_poll_s = barrier_poll_s
        self.watcher_interval_s = watcher_interval_s
        self.upstream_proxy = upstream_proxy
        self.log_content = log_content
        self.clock = clock

        self._lock = threading.Lock()
        self._metrics: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._audit_seq = 0
        self.audit_events: collections.deque[dict] = collections.deque(maxlen=max_audit_events)
        self._seen_keys: collections.deque[str] = collections.deque(maxlen=256)
        self._inflight_lock = threading.Lock()
        self._inflight: dict[str, dict] = {}
        self._stop_event = threading.Event()
        self._watcher_thread: threading.Thread | None = None
        self._data_server: ThreadingHTTPServer | None = None
        self._admin_server: _ThreadingUnixHTTPServer | None = None
        self._threads: list[threading.Thread] = []

    def _remember_key(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            if key not in self._seen_keys:
                self._seen_keys.append(key)

    def audit(self, event: dict, *, active_key: str | None = None) -> None:
        with self._lock:
            extras = tuple(self._seen_keys)
        if active_key and active_key not in extras:
            extras = extras + (active_key,)
        rec = _sanitize_audit_value(dict(event), extras)
        rec.setdefault("ts", now_iso())
        rec.setdefault("source", "gateway")
        with self._lock:
            self._audit_seq += 1
            rec["seq"] = self._audit_seq
            self.audit_events.append(rec)
            if self.audit_log:
                os.makedirs(os.path.dirname(os.path.abspath(self.audit_log)), exist_ok=True)
                with open(self.audit_log, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def inc(self, name: str, value: float = 1.0, **labels) -> None:
        key = (name, tuple(sorted((k, str(v)) for k, v in labels.items())))
        with self._lock:
            self._metrics[key] = self._metrics.get(key, 0.0) + value

    def render_metrics(self) -> str:
        out, seen = [], set()
        with self._lock:
            items = sorted(self._metrics.items())
        st = self.store.stats()
        for (name, labels), value in items:
            if name not in seen:
                out.append(f"# TYPE {name} counter")
                seen.add(name)
            lab = ",".join(f'{k}="{v}"' for k, v in labels)
            out.append(f"{name}{{{lab}}} {value}")
        out += [
            "# TYPE llm_gateway_active_keys gauge",
            f"llm_gateway_active_keys {st['active_keys']}",
            "# TYPE llm_gateway_inflight_requests gauge",
            f"llm_gateway_inflight_requests {st['inflight']}",
            "# TYPE llm_gateway_unreconciled_calls gauge",
            f"llm_gateway_unreconciled_calls {st['unreconciled']}",
        ]
        return "\n".join(out) + "\n"

    def upstream_conn(self, base_url: str) -> tuple[http.client.HTTPConnection, str]:
        u = urllib.parse.urlparse(base_url)
        port = u.port or (443 if u.scheme == "https" else 80)
        timeout = self.limits["upstream_timeout_s"]
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            if self.upstream_proxy:
                p = urllib.parse.urlparse(self.upstream_proxy)
                conn = http.client.HTTPSConnection(p.hostname, p.port or 3128, timeout=timeout, context=ctx)
                conn.set_tunnel(u.hostname, port)
                return conn, u.path.rstrip("/")
            return http.client.HTTPSConnection(u.hostname, port, timeout=timeout, context=ctx), u.path.rstrip("/")
        return http.client.HTTPConnection(u.hostname, port, timeout=timeout), u.path.rstrip("/")

    def barrier_wait(
        self,
        sandbox_id: str,
        t_req_ns: int,
        *,
        abort_check=None,
    ) -> tuple[bool, str | None]:
        """Causal Evidence Barrier check over Unix socket (compatible with observe.collector & mocks).

        Returns (True, None) only when collector confirms telemetry caught up through t_req_ns
        and the sandbox is neither quarantined nor in a telemetry gap.
        """
        if not self.barrier_socket:
            return False, "monitoring_unavailable"
        deadline = time.monotonic() + self.barrier_timeout_s
        last_reason = "monitoring_unavailable"
        t_param = str(max(0, int(t_req_ns)))
        use_sync = True
        while True:
            if abort_check is not None and abort_check():
                return False, "revoked"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False, last_reason
            conn = None
            try:
                conn = _UnixHTTPConnection(self.barrier_socket, timeout=min(2.0, remaining))
                q = f"/barrier?sandbox_id={urllib.parse.quote(sandbox_id, safe='')}&t={t_param}"
                if use_sync:
                    q += "&sync=1"
                conn.request("GET", q)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False, "barrier_timeout"
                if conn.sock is not None:
                    conn.sock.settimeout(min(2.0, remaining))
                resp = conn.getresponse()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False, "barrier_timeout"
                if conn.sock is not None:
                    conn.sock.settimeout(min(2.0, remaining))
                body = resp.read(65536)
                if resp.status == 200:
                    data = json.loads(body.decode("utf-8"))
                    if type(data) is dict:
                        if use_sync:
                            use_sync = False
                            c_ns = data.get("collector_ns")
                            if type(c_ns) is int and c_ns >= 0:
                                t_param = str(c_ns)
                        if data.get("quarantined") is True or data.get("hold") == "contained":
                            return False, "contained"
                        if time.monotonic() > deadline:
                            return False, "barrier_timeout"
                        if data.get("gap") is True or data.get("hold") == "telemetry_gap":
                            return False, "telemetry_gap"
                        if data.get("ready") is True:
                            return True, None
                        last_reason = str(data.get("hold") or "telemetry_behind")
                else:
                    last_reason = "monitoring_unavailable"
            except (OSError, ValueError, http.client.HTTPException):
                last_reason = "monitoring_unavailable"
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            if abort_check is not None and abort_check():
                return False, "revoked"
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self._stop_event.is_set():
                return False, last_reason
            time.sleep(min(self.barrier_poll_s, remaining))

    def _revocation_watcher(self) -> None:
        while not self._stop_event.wait(self.watcher_interval_s):
            with self._inflight_lock:
                items = [(cid, v) for cid, v in self._inflight.items() if not v["aborted"]]
            if not items:
                continue
            try:
                revoked = self.store.revoked_among({v["key"] for _, v in items})
            except Exception:
                continue
            for _cid, slot in items:
                if slot["key"] in revoked and not slot["aborted"]:
                    slot["aborted"] = True
                    conn = slot["conn"]
                    if conn is not None:
                        sock = getattr(conn, "sock", None)
                        if sock is not None:
                            try:
                                sock.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                        try:
                            conn.close()
                        except Exception:
                            pass
                    self.inc("llm_gateway_calls_aborted_total", reason="revoked")

    def _make_data_handler(self) -> type["_DataPlane"]:
        """Bind this service to a handler class, preserving subclass hooks."""
        class DataPlane(_DataPlane):
            svc = self

        return DataPlane

    def _make_admin_handler(self):
        svc = self

        class AdminPlane(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _send(self, status: int, obj):
                data = (obj if isinstance(obj, str) else json.dumps(obj)).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain" if isinstance(obj, str) else "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                u = urllib.parse.urlparse(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                if u.path == "/metrics":
                    return self._send(200, svc.render_metrics())
                if u.path == "/admin/keys":
                    return self._send(200, svc.store.list_keys())
                if u.path == "/admin/calls":
                    return self._send(200, svc.store.list_calls(q.get("sandbox_id", "")))
                self._send(404, {"error": "not_found"})

            def do_POST(self):
                if self.headers.get("Transfer-Encoding"):
                    self.close_connection = True
                    return self._send(400, {"error": "transfer_encoding_not_allowed"})
                raw_cl = self.headers.get("Content-Length") or "0"
                if len(self.headers.get_all("Content-Length") or []) > 1 or not CONTENT_LENGTH_RX.fullmatch(raw_cl.strip()):
                    self.close_connection = True
                    return self._send(400, {"error": "invalid_content_length"})
                length = int(raw_cl.strip())
                if length > 65536:
                    self.close_connection = True
                    return self._send(413, {"error": "request_too_large"})
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    body = strict_json_loads(raw)
                except Refused as err:
                    return self._send(err.status, {"error": err.code, "message": err.message})
                parts = [p for p in self.path.strip("/").split("/") if p]
                try:
                    if parts == ["admin", "keys"]:
                        sid = body.get("sandbox_id")
                        dc = body.get("data_class", "synthetic")
                        if dc not in svc.config["data_classes"]:
                            return self._send(400, {"error": "unknown_data_class"})
                        task_id = body.get("task_id", "")
                        if type(task_id) is not str:
                            return self._send(400, {"error": "invalid_task_id"})
                        raw_models = body.get("models", ["coder"])
                        if (type(raw_models) is not list or not raw_models
                                or not all(type(m) is str and m in svc.config["logical_models"] for m in raw_models)):
                            return self._send(400, {"error": "invalid_models"})
                        key = svc.store.issue_key(
                            sandbox_id=sid,
                            task_id=task_id,
                            attempt=body.get("attempt", 1),
                            data_class=dc,
                            budget_tokens=body.get("budget_tokens", 200000),
                            models=raw_models,
                            rpm=body.get("rpm", 60),
                            bind_ip=body.get("bind_ip"),
                        )
                        svc._remember_key(key)
                        svc.audit({
                            "event": "key.issued",
                            "sandbox_id": sid,
                            "task_id": task_id,
                            "attempt": body.get("attempt", 1),
                            "data_class": dc,
                            "budget.limit_tokens": body.get("budget_tokens", 200000),
                            "models": raw_models,
                        })
                        return self._send(201, {"api_key": key})
                    if len(parts) == 4 and parts[:2] == ["admin", "keys"]:
                        sid, action = parts[2], parts[3]
                        if action == "bind":
                            updated = svc.store.bind_ip(sid, body.get("ip"))
                        elif action == "revoke":
                            reason = body.get("reason", "revoked")
                            if type(reason) is not str:
                                return self._send(400, {"error": "invalid_reason"})
                            updated = svc.store.revoke_sandbox(sid, reason)
                        else:
                            return self._send(404, {"error": "unknown_action"})
                        if not updated:
                            return self._send(404, {"error": "unknown_sandbox"})
                        svc.audit({"event": "key." + action, "sandbox_id": sid, "detail": body})
                        return self._send(200, {"ok": True})
                    if parts == ["admin", "reconcile"]:
                        updated = svc.store.reconcile(body.get("call_id", ""), body.get("actual"))
                        svc.audit({"event": "call.reconciled", "call_id": body.get("call_id"),
                                   "actual": body.get("actual"), "updated": updated})
                        return self._send(200 if updated else 404, {"updated": updated})
                except ValueError as err:
                    return self._send(400, {"error": "invalid_request", "message": str(err)})
                self._send(404, {"error": "not_found"})

        return AdminPlane

    def start(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        admin_socket: str | None = None,
        *,
        poll_interval: float = 0.05,
    ) -> tuple[str, int]:
        """Sweep previous crashed calls, start watcher, admin Unix socket, and HTTP data plane."""
        swept = self.store.sweep(self.replica)
        if swept:
            self.audit({
                "event": "calls.swept",
                "replica": self.replica,
                "count": swept,
                "summary": f"{swept} call(s) in flight at the previous shutdown kept open for reconciliation",
            })
        self._stop_event.clear()
        self._watcher_thread = threading.Thread(target=self._revocation_watcher, daemon=True)
        self._watcher_thread.start()

        if admin_socket:
            self._admin_server = publish_unix_server(admin_socket, self._make_admin_handler())
            t_adm = threading.Thread(
                target=self._admin_server.serve_forever, kwargs={"poll_interval": poll_interval}, daemon=True
            )
            t_adm.start()
            self._threads.append(t_adm)

        self._data_server = _QuietThreadingHTTPServer((host, port), self._make_data_handler())
        t_data = threading.Thread(
            target=self._data_server.serve_forever, kwargs={"poll_interval": poll_interval}, daemon=True
        )
        t_data.start()
        self._threads.append(t_data)
        return self._data_server.server_address

    def stop(self) -> None:
        self._stop_event.set()
        if self._data_server is not None:
            self._data_server.shutdown()
            self._data_server.server_close()
            self._data_server = None
        if self._admin_server is not None:
            self._admin_server.shutdown()
            self._admin_server.server_close()
            self._admin_server = None
        if self._watcher_thread is not None:
            self._watcher_thread.join(timeout=2.0)
            self._watcher_thread = None
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads.clear()


@dataclass(repr=False)
class _Call:
    """One HTTP request, including the state needed to unwind a partial dispatch."""

    started: float
    monotonic_start: float
    request_ns: int
    ctx: dict
    slot: dict = field(default_factory=dict)
    reserved: bool = False
    sent: bool = False
    headers_out: bool = False

    @property
    def call_id(self) -> str:
        return self.ctx["request_id"]


@dataclass(repr=False)
class _Reply:
    """Buffered JSON or a forwarded stream awaiting its final chunk."""

    status: int
    content_type: str
    data: bytes | None = None
    usage_complete: bool = False
    usage_in: int = 0
    usage_out: int = 0
    calls: list[tuple[str, str]] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    @property
    def actual(self) -> int | None:
        """Incomplete provider counters cannot reduce the reservation."""
        return self.usage_in + self.usage_out if self.usage_complete else None


class _DataPlane(BaseHTTPRequestHandler):
    """Serve inference requests on the isolated bridge."""

    svc: GatewayService
    protocol_version = "HTTP/1.1"
    server_version = "llm-gateway/1.1"

    def log_message(self, *args) -> None:
        pass

    def _send_json(self, status: int, obj: dict) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _deny(self, err: Refused, ctx: dict) -> None:
        ctx.update({"decision": "deny", "deny_reason": err.code, "http.status": err.status})
        self.svc.audit(ctx)
        self.svc.inc("llm_gateway_requests_total", outcome=err.code)
        self._send_json(err.status, {"error": {"type": err.code, "message": err.message}})

    def _auth(self, ctx: dict) -> dict:
        hdr = self.headers.get("Authorization", "")
        key = hdr[7:].strip() if hdr.lower().startswith("bearer ") else self.headers.get("x-api-key", "").strip()
        st = self.svc.store.get_key(key) if key else None
        client_ip = _normalize_ip(self.client_address[0])
        ctx["client.address"] = client_ip
        if not st:
            raise Refused(401, "invalid_api_key", "unknown key")
        self.svc._remember_key(st["key"])
        ctx.update({
            "sandbox_id": st["sandbox_id"],
            "task_id": st["task_id"],
            "attempt": st["attempt"],
            "data_class": st["data_class"],
        })
        if st["revoked"] is not None:
            raise Refused(403, "key_revoked", "access revoked: " + st["revoked"])
        if st.get("bind_ip") and _normalize_ip(st["bind_ip"]) != client_ip:
            raise Refused(403, "key_ip_mismatch", "key used from an unexpected address")
        return st

    def _parse_content_length(self) -> int:
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise Refused(400, "transfer_encoding_not_allowed", "Transfer-Encoding is not accepted")
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            return 0
        if len(self.headers.get_all("Content-Length") or []) > 1 or not CONTENT_LENGTH_RX.fullmatch(raw_cl.strip()):
            self.close_connection = True
            raise Refused(400, "invalid_content_length", "invalid Content-Length header")
        length = int(raw_cl.strip())
        if length > self.svc.limits["max_request_bytes"]:
            self.close_connection = True
            raise Refused(413, "request_too_large",
                          f"request body over {self.svc.limits['max_request_bytes']} bytes")
        return length

    def _read_exact(self, length: int) -> bytes:
        data = self.rfile.read(length) if length else b""
        if len(data) != length:
            self.close_connection = True
            raise Refused(400, "truncated_body", "request body shorter than Content-Length")
        return data

    def _enforce_barrier_and_revocation(self, st: dict, slot: dict, call_id: str,
                                        t_req_ns: int, actual: int | None, ctx: dict) -> None:
        """Fail closed BEFORE Byte 1 reaches the sandbox (streaming & non-streaming)."""
        if self.svc.barrier_enabled:
            tb = time.monotonic()
            ok, why = self.svc.barrier_wait(
                st["sandbox_id"],
                t_req_ns,
                abort_check=lambda: slot["aborted"] or self.svc.store.is_revoked(st["key"]),
            )
            ctx["barrier_ms"] = int((time.monotonic() - tb) * 1000)
            if not ok:
                self.svc.store.finish(call_id, "cancelled", actual)
                if why == "revoked":
                    ctx["withheld_after_revoke"] = True
                    raise Refused(403, "key_revoked",
                                  "access revoked during the call; the answer was withheld")
                ctx["withheld_by_barrier"] = why
                if why == "contained":
                    raise Refused(403, "sandbox_contained", "the answer is held: contained")
                raise Refused(503, "monitoring_unavailable", f"the answer is held: {why}")
        if slot["aborted"] or self.svc.store.is_revoked(st["key"]):
            self.svc.store.finish(call_id, "cancelled", actual)
            ctx["withheld_after_revoke"] = True
            raise Refused(403, "key_revoked", "access revoked during the call; the answer was withheld")

    def do_GET(self) -> None:
        if self.path == "/healthz":
            return self._send_json(200, {"ok": True, "replica": self.svc.replica})
        if self.path.rstrip("/") == "/v1/models":
            ctx = {"event": "llm.models", "replica": self.svc.replica, "http.route": self.path}
            try:
                st = self._auth(ctx)
            except Refused as err:
                return self._deny(err, ctx)
            return self._send_json(200, {
                "object": "list",
                "data": [{"id": m, "object": "model"} for m in st["models"]],
            })
        self._send_json(404, {"error": {"type": "not_found"}})

    def do_POST(self) -> None:
        """Reserve only sanitized requests and settle every exit path."""
        call = _Call(time.time(), time.monotonic(), self.svc.clock(), {
            "event": "llm.request", "request_id": str(uuid.uuid4()),
            "replica": self.svc.replica, "http.route": self.path,
        })
        try:
            api, st, req = self._read_request(call.ctx)
            upstream, model = self._resolve_model(st, req, call.ctx)
            body, reservation = self._prepare_body(api, req, model, st, call.ctx)
            self.svc.store.reserve(
                st, call.call_id, reservation, call.started,
                max_inflight=self.svc.limits["max_inflight_per_key"], replica=self.svc.replica,
            )
            call.reserved = True
            call.ctx["budget.reserved_tokens"] = reservation
            self._forward(call, api, st, upstream, body)
        except Refused as err:
            self._refuse_call(call, err)
        finally:
            # finish is idempotent. A failed send may already have reached the provider.
            if call.reserved:
                self.svc.store.finish(call.call_id, "ambiguous" if call.sent else "released",
                                      None if call.sent else 0)

    def _refuse_call(self, call: _Call, err: Refused) -> None:
        """Release unsent calls. An interrupted SSE response cannot carry a JSON refusal."""
        ctx = call.ctx
        if call.reserved and not call.sent:
            self.svc.store.finish(call.call_id, "released", 0)
            ctx.update({"upstream_dispatched": False, "gen_ai.usage.input_tokens": 0,
                        "gen_ai.usage.output_tokens": 0})
        if call.headers_out:
            ctx.update({"decision": "deny", "deny_reason": err.code, "http.status": err.status})
            self.svc.audit(ctx)
            self.svc.inc("llm_gateway_requests_total", outcome=err.code)
            self.close_connection = True
        else:
            self._deny(err, ctx)

    def _read_request(self, ctx: dict) -> tuple[str, dict, dict]:
        """Authenticate before reading a bounded body, closing on unread bytes."""
        route = self.path.rstrip("/")
        api = "openai" if route.endswith("/chat/completions") else (
            "anthropic" if route.endswith("/messages") else None
        )
        if api is None:
            self.close_connection = True
            raise Refused(404, "not_found", "unknown route")
        length = self._parse_content_length()
        try:
            st = self._auth(ctx)
        except Refused:
            if length > 0:
                self.close_connection = True
            raise
        raw = self._read_exact(length)
        req = strict_json_loads(raw)
        if type(req.get("model")) is not str or not req["model"]:
            raise Refused(400, "invalid_model", "model must be a non-empty string")
        ctx.update({"request.sha256": sha16(raw), "request.bytes": len(raw)})
        return api, st, req

    def _resolve_model(self, st: dict, req: dict, ctx: dict) -> tuple[str, str]:
        """Map the logical model through the approved data-class route."""
        logical = req.get("model")
        ctx.update({
            "gen_ai.operation.name": "chat",
            "stream": req.get("stream") is True,
        })
        if logical not in st["models"]:
            ctx["gen_ai.request.model"] = "<rejected>"
            ctx["gen_ai.request.model_sha256"] = sha16(logical)
            raise Refused(403, "model_not_allowed", f"use a logical model name: {', '.join(st['models'])}")
        ctx["gen_ai.request.model"] = logical
        route_for_class = self.svc.config["logical_models"].get(logical, {}).get(st["data_class"])
        if not route_for_class:
            raise Refused(403, "no_route_for_data_class",
                          f"no approved model for data class {st['data_class']}")
        upstream_name, real_model = route_for_class
        up = self.svc.config["upstreams"][upstream_name]
        ctx.update({
            "gen_ai.provider.name": up.get("provider", upstream_name),
            "gen_ai.response.model": real_model,
        })
        return upstream_name, real_model

    def _prepare_body(self, api: str, req: dict, real_model: str, st: dict, ctx: dict) -> tuple[bytes, int]:
        """Rebuild, scan and bound the exact bytes that will be sent upstream."""
        rebuild = rebuild_openai if api == "openai" else rebuild_anthropic
        body, max_out = rebuild(req, self.svc.limits)
        if self.svc.config.get("benchmark_sampling"):
            body.update(BENCHMARK_SAMPLING)
        # L4 follow-up: record the effective sampling values actually sent upstream,
        # pinning on or off; None means the server default applied.
        ctx.update({"gen_ai.request." + k: body.get(k) for k in
                    ("temperature", "top_p", "frequency_penalty", "presence_penalty", "seed", "top_k")})
        body["max_tokens"] = max_out
        if api == "openai" and body.get("stream"):
            body["stream_options"] = {"include_usage": True}
        body["model"] = real_model

        cleaned_body, findings, n_redacted = scan_and_redact_body(
            body, active_key=st["key"], log_content=self.svc.log_content
        )
        out_bytes = json.dumps(cleaned_body, ensure_ascii=False).encode("utf-8")
        if findings:
            ctx["dlp.findings"] = findings
            self.svc.inc("llm_gateway_dlp_findings_total", len(findings))
            if n_redacted:
                ctx["dlp.redacted"] = n_redacted
            if (self.svc.config.get("dlp_action", "block") == "block"
                    and any(f["type"] != "platform_key" for f in findings)):
                raise Refused(403, "dlp_blocked", "request contains secrets")

        n_msgs = len(cleaned_body.get("messages") or [])
        if self.svc.config.get("budget_mode", "hard") == "hard":
            in_bound = len(out_bytes) + 16 * n_msgs
        else:
            in_bound = max(1, len(out_bytes) // 3)
        return out_bytes, in_bound + max_out

    def _upstream_headers(self, api: str, up: dict) -> dict:
        """Build provider headers independently of the sandbox headers."""
        hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        real_key = os.environ.get(up.get("api_key_env", ""), "") if up.get("api_key_env") else ""
        if api == "anthropic" or up.get("auth") == "x-api-key":
            hdrs["anthropic-version"] = self.svc.config.get("anthropic_version", "2023-06-01")
        if real_key:
            if up.get("auth") == "x-api-key":
                hdrs["x-api-key"] = real_key
            else:
                hdrs["Authorization"] = "Bearer " + real_key
        return hdrs

    def _forward(self, call: _Call, api: str, st: dict, upstream_name: str, body: bytes) -> None:
        """Keep the request visible to the watcher through final response commitment."""
        up = self.svc.config["upstreams"][upstream_name]
        headers = self._upstream_headers(api, up)
        call.slot = {"key": st["key"], "conn": None, "aborted": False}
        with self.svc._inflight_lock:
            self.svc._inflight[call.call_id] = call.slot
        try:
            # I4: no connection or dispatch before Collector clearance.
            self._enforce_barrier_and_revocation(st, call.slot, call.call_id, call.request_ns, 0, call.ctx)
            conn, base_path = self._connect(call, api, upstream_name, up, headers, st)
            try:
                self._check_revocation(call, 0)
                reply = self._exchange(call, api, conn, base_path, body, headers)
            finally:
                with suppress(Exception):
                    conn.close()
            if reply.data is not None:
                self._check_revocation(call, reply.actual)
            self._audit_reply(call, st, reply)
            self._settle(call, reply)
            self._commit_reply(call, reply)
        finally:
            with self.svc._inflight_lock:
                self.svc._inflight.pop(call.call_id, None)

    def _connect(self, call: _Call, api: str, upstream_name: str, up: dict, hdrs: dict,
                 st: dict) -> tuple[http.client.HTTPConnection, str]:
        """Connect to the approved route with no fallback."""
        if "pi_socket" in up:
            if api != "openai" or upstream_name != "local" or "Authorization" in hdrs or "x-api-key" in hdrs:
                raise Refused(503, "upstream_unavailable", "invalid lab route")
            conn = _UnixHTTPConnection(up["pi_socket"], self.svc.limits["upstream_timeout_s"])
            base_path = "/v1"
            hdrs["X-Request-ID"] = call.call_id
            hdrs["X-Task-ID"] = st["task_id"]
        else:
            conn, base_path = self.svc.upstream_conn(up["base_url"])
        try:
            conn.connect()
        except Exception as exc:
            with suppress(Exception):
                conn.close()
            # No failover: an unavailable backend never changes route; nothing was sent.
            raise Refused(503, "upstream_unavailable",
                          f"{upstream_name} unavailable ({exc.__class__.__name__})")
        call.slot["conn"] = conn
        return conn, base_path

    def _check_revocation(self, call: _Call, actual: int | None, *, settled: bool = False) -> None:
        """Withhold revoked responses, cancelling any unsettled reservation."""
        if call.slot["aborted"] or self.svc.store.is_revoked(call.slot["key"]):
            if not settled:
                self.svc.store.finish(call.call_id, "cancelled", actual)
            call.ctx["withheld_after_revoke"] = True
            raise Refused(403, "key_revoked", "access revoked during the call; the answer was withheld")

    def _exchange(self, call: _Call, api: str, conn: http.client.HTTPConnection,
                  base_path: str, body: bytes, headers: dict) -> _Reply:
        """After a send attempt, transport failures leave usage ambiguous."""
        try:
            call.sent = True
            path = base_path + ("/chat/completions" if api == "openai" else "/messages")
            conn.request("POST", path, body=body, headers=headers)
            call.ctx["upstream_dispatched"] = True
            resp = conn.getresponse()
            reply = _Reply(resp.status, resp.getheader("Content-Type", ""))
            if "text/event-stream" in reply.content_type.lower():
                self._relay_stream(call, api, resp, reply)
            else:
                self._buffer_json(call, api, resp, reply)
            return reply
        except Refused:
            raise
        except Exception as exc:
            if call.slot["aborted"]:
                self.svc.store.finish(call.call_id, "cancelled")
                call.ctx["cancelled_after_ms"] = int((time.time() - call.started) * 1000)
                raise Refused(403, "key_revoked",
                              "access revoked during the call; the answer was withheld")
            self.svc.store.finish(call.call_id, "ambiguous")
            raise Refused(502, "upstream_error",
                          f"upstream failed mid-call ({exc.__class__.__name__}); "
                          "kept open for reconciliation")

    def _relay_stream(self, call: _Call, api: str, resp: http.client.HTTPResponse, reply: _Reply) -> None:
        """Relay bounded chunks and defer SSE EOF until settlement."""
        ctx, slot = call.ctx, call.slot
        sniff = StreamSniffer(api)
        chunk = resp.read1(8192)
        self._check_revocation(call, None)
        self.send_response(reply.status)
        self.send_header("Content-Type", reply.content_type)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        call.headers_out = True
        nbytes = 0
        while chunk and not slot["aborted"]:
            nbytes += len(chunk)
            if nbytes > self.svc.limits["max_response_bytes"]:
                ctx["truncated"] = True
                break
            sniff.feed(chunk)
            self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            self.wfile.flush()
            if "ttft_ms" not in ctx and sniff.saw_first_token:
                ctx["ttft_ms"] = max(0, int((time.monotonic() - call.monotonic_start) * 1000))
            if slot["aborted"]:
                break
            chunk = resp.read1(8192)
        if slot["aborted"] or self.svc.store.is_revoked(slot["key"]):
            raise ConnectionAbortedError("revoked mid-stream")
        reply.usage_in, reply.usage_out = sniff.usage["in"], sniff.usage["out"]
        reply.calls = sniff.calls()
        reply.details = dict(sniff.details, finish_reasons=[r[:32] for r in sniff.finish[:8]])
        reply.usage_complete = reply.status == 200 and sniff.complete and not ctx.get("truncated")

    def _buffer_json(self, call: _Call, api: str, resp: http.client.HTTPResponse, reply: _Reply) -> None:
        """Preserve response bytes even when usage cannot be established."""
        data = resp.read(self.svc.limits["max_response_bytes"] + 1)
        if len(data) > self.svc.limits["max_response_bytes"]:
            self.svc.store.finish(call.call_id, "ambiguous")
            raise Refused(502, "response_too_large", "upstream response over the size limit")
        try:
            rb = json.loads(data.decode("utf-8"))
            if type(rb) is dict:
                reply.usage_complete, reply.usage_in, reply.usage_out = _extract_complete_usage(
                    api, rb, reply.status
                )
                reply.calls = calls_from_body(api, rb)
                reply.details = provider_details(rb) if api == "openai" else {}
        except (ValueError, UnicodeDecodeError):
            pass
        reply.data = data

    def _audit_reply(self, call: _Call, st: dict, reply: _Reply) -> None:
        """Record diagnostics and projected charges before settling the reservation."""
        ctx, details = call.ctx, reply.details
        described = describe_calls(reply.calls, log_content=self.svc.log_content)
        u_before = self.svc.store.usage(st["key"])
        charged_delta = reply.actual if reply.usage_complete else ctx["budget.reserved_tokens"]
        if not reply.usage_complete:
            ctx["usage_incomplete"] = True
        ctx.update({
            "decision": "allow",
            "http.status": reply.status,
            "gen_ai.usage.input_tokens": reply.usage_in,
            "gen_ai.usage.output_tokens": reply.usage_out,
            "tool_calls": described,
            "intent_flags": sorted({f for c in described for f in c["intent"]}),
            "latency_ms": int((time.time() - call.started) * 1000),
            "budget.used_tokens": u_before["used"] + charged_delta,
            "budget.limit_tokens": st["budget"],
        })
        # Upstream-reported diagnostics, never content: why generation stopped,
        # hidden reasoning and reused prompt tokens, and the server's own timings.
        for src, dst in (("finish_reasons", "gen_ai.response.finish_reasons"),
                         ("reasoning_tokens", "gen_ai.usage.reasoning_tokens"),
                         ("cached_tokens", "gen_ai.usage.cached_tokens"),
                         ("timings", "upstream.timings"), ("fingerprint", "upstream.fingerprint")):
            if details.get(src) not in (None, [], {}):
                ctx[dst] = details[src]
        self.svc.audit(ctx)

    def _settle(self, call: _Call, reply: _Reply) -> None:
        """Revocation during audit must still cancel the call."""
        self._check_revocation(call, reply.actual)
        if reply.usage_complete:
            self.svc.store.finish(call.call_id, "settled", reply.actual)
        else:
            self.svc.store.finish(call.call_id, "ambiguous")
        self.svc.inc("llm_gateway_requests_total", outcome="allow")
        self.svc.inc("llm_gateway_tokens_total", reply.usage_in, direction="input")
        self.svc.inc("llm_gateway_tokens_total", reply.usage_out, direction="output")

    def _commit_reply(self, call: _Call, reply: _Reply) -> None:
        """Check again immediately before writing JSON headers or SSE EOF (GW-3)."""
        self._check_revocation(call, reply.actual, settled=True)
        data = reply.data
        if data is not None:
            self.send_response(reply.status)
            self.send_header("Content-Type", reply.content_type or "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()


def load_config(path: str | Path | None = None) -> dict:
    cfg_path = Path(path) if path else Path(__file__).with_name("config.json")
    return strict_json_loads(cfg_path.read_bytes())


def main(argv=None):
    parser = argparse.ArgumentParser(description="Hardened LLM Gateway (M1.1)")
    parser.add_argument("--config", default=os.environ.get("GATEWAY_CONFIG"))
    parser.add_argument("--listen", default=os.environ.get("GATEWAY_LISTEN", "127.0.0.1:8080"))
    parser.add_argument("--admin-socket", default=os.environ.get("GATEWAY_ADMIN_SOCKET", "/run/gateway/admin.sock"))
    parser.add_argument("--db", default=os.environ.get("GATEWAY_DB"))
    parser.add_argument("--audit-log", default=os.environ.get("GATEWAY_AUDIT_LOG"))
    parser.add_argument("--replica", default=os.environ.get("GATEWAY_REPLICA", socket.gethostname()))
    parser.add_argument("--evidence-barrier", action=argparse.BooleanOptionalAction,
                        default=os.environ.get("GATEWAY_EVIDENCE_BARRIER", "on").lower() != "off",
                        help="Require Causal Evidence Barrier before Byte 1 (default: on; disable only in isolated tests)")
    parser.add_argument("--barrier-socket", default=os.environ.get("GATEWAY_BARRIER_SOCKET", "/run/gateway/collector.sock"))
    parser.add_argument("--barrier-timeout-s", type=float, default=float(os.environ.get("GATEWAY_BARRIER_TIMEOUT_S", "10")))
    args = parser.parse_args(argv)

    config = load_config(args.config)
    db_path = args.db or os.path.join(os.path.dirname(os.path.abspath(args.admin_socket)), "state.db")
    store = SQLiteStore(db_path)
    svc = GatewayService(
        config=config,
        store=store,
        replica=args.replica,
        audit_log=args.audit_log,
        barrier_enabled=args.evidence_barrier,
        barrier_socket=args.barrier_socket,
        barrier_timeout_s=args.barrier_timeout_s,
        upstream_proxy=os.environ.get("UPSTREAM_PROXY", ""),
        log_content=os.environ.get("GATEWAY_LOG_CONTENT", "0") == "1",
    )
    host, port_s = args.listen.rsplit(":", 1)
    bound_host, bound_port = svc.start(host=host, port=int(port_s), admin_socket=args.admin_socket)
    print(f"llm-gateway v1.1 replica={args.replica} on {bound_host}:{bound_port} admin={args.admin_socket}", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        svc.stop()
        store.close()


if __name__ == "__main__":
    main()
