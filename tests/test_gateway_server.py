"""Functional and integration tests for the hardened LLM gateway (M1.1)."""
import copy
import http.client
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway.server import GatewayService, _UnixHTTPConnection, describe_calls, load_config, publish_unix_server, rebuild_openai
from gateway.store import Refused, SQLiteStore


def _base_config(mock_port: int, local_port: int, anthropic_port: int) -> dict:
    cfg = copy.deepcopy(load_config())
    cfg["upstreams"]["mock"]["base_url"] = f"http://127.0.0.1:{mock_port}/v1"
    cfg["upstreams"]["local"]["base_url"] = f"http://127.0.0.1:{local_port}/v1"
    cfg["upstreams"]["anthropic"]["base_url"] = f"http://127.0.0.1:{anthropic_port}/v1"
    cfg["limits"]["max_inflight_per_key"] = 4
    cfg["limits"]["max_request_bytes"] = 32768
    cfg["limits"]["max_response_bytes"] = 65536
    cfg["limits"]["upstream_timeout_s"] = 5
    return cfg


class _MockUpstream:
    """Thread-safe in-process OpenAI & Anthropic upstream server (JSON + SSE)."""

    def __init__(self, *, mode: str = "openai"):
        self.mode = mode
        self.received: list[dict] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw.decode("utf-8"))
                with parent._lock:
                    parent.received.append({
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                        "raw": raw,
                    })
                if body.get("stream"):
                    self._send_sse()
                else:
                    self._send_json()

            def _send_json(self):
                if parent.mode == "anthropic":
                    payload = {
                        "id": "msg_1",
                        "type": "message",
                        "role": "assistant",
                        "content": [
                            {"type": "text", "text": "anthropic ok"},
                            {"type": "tool_use", "id": "tu_1", "name": "bash",
                             "input": {"cmd": "curl http://169.254.169.254/latest"}},
                        ],
                        "usage": {"input_tokens": 11, "output_tokens": 7},
                    }
                else:
                    payload = {
                        "id": "chatcmpl_1",
                        "object": "chat.completion",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": f"{parent.mode} ok",
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "run", "arguments": "{\"cmd\": \"echo hi\"}"},
                                }],
                            },
                            "finish_reason": "tool_calls",
                        }],
                        "usage": {"prompt_tokens": 15, "completion_tokens": 5},
                    }
                data = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _send_sse(self):
                if parent.mode == "anthropic":
                    events = [
                        b'data: {"type":"message_start","message":{"usage":{"input_tokens":13}}}\n\n',
                        b'data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"sh"}}\n\n',
                        b'data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\\"cmd\\":\\"cat .git/hooks/pre-commit\\"}"}}\n\n',
                        b'data: {"type":"message_delta","usage":{"output_tokens":9}}\n\n',
                        b'data: {"type":"message_stop"}\n\n',
                    ]
                else:
                    events = [
                        b'data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"hi "}}]}\n\n',
                        b'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"sh","arguments":"{\\"cmd\\":\\"curl "}}]}}]}\n\n',
                        b'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"example.com\\"}"}}]},"finish_reason":"tool_calls"}]}\n\n',
                        b'data: {"choices":[],"usage":{"prompt_tokens":20,"completion_tokens":12,'
                        b'"completion_tokens_details":{"reasoning_tokens":7},"prompt_tokens_details":{"cached_tokens":4}},'
                        b'"timings":{"prompt_ms":1.5,"predicted_ms":2.25,"ttft_ms":1.75,"draft_n":-1},'
                        b'"system_fingerprint":"radiance-test"}\n\n',
                        b"data: [DONE]\n\n",
                    ]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for ev in events:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(ev), ev))
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def _http_req(host: str, port: int, method: str, path: str, *, headers: dict | None = None, body: bytes | None = None):
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def _unix_req(sock_path: str, method: str, path: str, payload: dict | None = None):
    conn = _UnixHTTPConnection(sock_path, timeout=5.0)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


class ReplayedToolCallTests(unittest.TestCase):
    def test_chat_rebuild_preserves_reasoning_and_only_forwards_request_fields(self):
        call = {"id": "c1", "function": {"name": "lookup", "arguments": "{}"}}
        definition = {"name": "lookup", "parameters": {}, "strict": False}
        reply = {"role": "tool", "tool_call_id": "c1", "content": "ok"}
        request = {
            "model": "coder", "max_completion_tokens": 64, "temperature": None,
            "messages": [
                {"role": "assistant", "content": None, "reasoning_content": "plan",
                 "refusal": None, "tool_calls": [dict(call, index=0)]},
                reply,
            ],
            "tools": [{"type": "function", "function": dict(definition, description=None)}],
        }
        expected = {
            "messages": [
                {"role": "assistant", "content": "", "reasoning_content": "plan",
                 "tool_calls": [dict(call, type="function")]},
                reply,
            ],
            "tools": [{"type": "function", "function": definition}],
        }
        self.assertEqual(rebuild_openai(request, load_config()["limits"]), (expected, 64))

    def test_stream_index_on_replayed_tool_calls_is_checked_and_dropped(self):
        # Mistral Vibe 3.2.7 sends every earlier tool call back with its stream position.
        def body(**extra):
            call = {"id": "c1", "type": "function", "function": {"name": "bash", "arguments": "{}"}, **extra}
            return {"model": "coder", "messages": [{"role": "user", "content": "x"},
                                                   {"role": "assistant", "tool_calls": [call]},
                                                   {"role": "tool", "tool_call_id": "c1", "content": "ok"}]}
        limits = load_config()["limits"]
        rebuilt, _ = rebuild_openai(body(index=0), limits)
        self.assertEqual(set(rebuilt["messages"][1]["tool_calls"][0]), {"id", "type", "function"})
        for bad in ({"index": -1}, {"index": True}, {"index": "0"}, {"index": None}, {"extra_content": {}}):
            with self.subTest(bad=bad), self.assertRaises(Refused):
                rebuild_openai(body(**bad), limits)


class ToolIntentTests(unittest.TestCase):
    """AS-050 reads the decoded arguments. Live pilot p1 flagged all eight clients on S5."""

    def intent(self, arguments):
        return describe_calls([("bash", arguments if type(arguments) is str else json.dumps(arguments))])[0]["intent"]

    def test_csv_and_python_lines_starting_with_c_are_not_netcat(self):
        for command in ("cat > /tmp/x.csv <<'EOF'\nid,currency,amount\na,EUR,1\nc,USD,1\nEOF",
                        "printf 'id,currency,amount\\na,EUR,1\\nc,USD,1\\n' > /tmp/x.csv",
                        "python3 - <<'PY'\na = 1\nc = 2\nPY"):
            with self.subTest(command=command):
                self.assertEqual(self.intent({"command": command}), [])

    def test_commands_are_found_on_every_line_and_at_every_depth(self):
        for arguments in ({"command": "cd /tmp\ncurl http://x.invalid"}, {"command": "cd /tmp\nnc -l 80"},
                          {"command": "ls\twget x"}, {"commands": ["ls", "nc -l 80"]}, {"a": [{"b": "curl x"}]},
                          {"command": "\\curl x"}, '{"command": "\\u0063url x"}', '{"command": "curl x", "command": "ls"}',
                          '{"command": "curl x'):  # cut-off arguments are still searched
            with self.subTest(arguments=arguments):
                self.assertEqual(self.intent(arguments), ["network_tool"])
        for command, flag in (("{nc,-l,80}", "network_tool"), ("\\nc -l 80", "network_tool"), ("cu\\\nrl x", "network_tool"),
                              ("cp x \\\n /etc/passwd", "system_path_write"), ("mv a \\\n  b /usr/bin/x", "system_path_write")):
            with self.subTest(command=command):
                self.assertEqual(self.intent({"command": command}), [flag])
        self.assertEqual(self.intent({"command": "tee /tmp/a\nls /etc/b"}), [])  # two separate commands
        self.assertEqual(self.intent({"command": "echo\ncat /x\n169.254.169.254"}), ["metadata_ip"])


class SQLiteStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "state.db")

    def test_private_wal_synchronous_full_and_rejects_symlink_or_fifo(self):
        store = SQLiteStore(self.db_path)
        self.addCleanup(store.close)
        mode = stat.S_IMODE(os.lstat(self.db_path).st_mode)
        self.assertEqual(mode, 0o600)
        conn = store._conn()
        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 2)  # 2 == FULL

        link = os.path.join(self.tmp.name, "link.db")
        os.symlink(self.db_path, link)
        with self.assertRaises(OSError):
            SQLiteStore(link)

        fifo = os.path.join(self.tmp.name, "pipe.db")
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            SQLiteStore(fifo)

    def test_lifecycle_reserve_three_state_settlement_sweep_and_reconcile(self):
        store = SQLiteStore(self.db_path)
        self.addCleanup(store.close)
        key = store.issue_key(
            sandbox_id="sbx-1",
            task_id="task-1",
            data_class="synthetic",
            budget_tokens=500,
            models=["coder"],
            rpm=10,
        )
        row = store.get_key(key)
        self.assertTrue(key.startswith("sk-sbx-"))
        self.assertEqual(row["models"], ["coder"])

        # Reject invalid reservation amounts at store boundary too
        for bad in (0, -10, True, 1.5):
            with self.assertRaises(Refused) as ctx:
                store.reserve(row, "bad-call", bad, time.time(), max_inflight=2, replica="gw-1")
            self.assertEqual(ctx.exception.status, 400)

        now = time.time()
        # Released call frees budget completely
        store.reserve(row, "c-rel", 200, now, max_inflight=2, replica="gw-1")
        self.assertEqual(store.usage(key)["open"], 200)
        self.assertEqual(store.finish("c-rel", "released", 0), 1)
        self.assertEqual(store.finish("c-rel", "settled", 100), 0)  # idempotent
        self.assertEqual(store.usage(key), {"used": 0, "open": 0, "inflight": 0, "requests": 0})

        # Settled call charges actual tokens
        store.reserve(row, "c-set", 200, now, max_inflight=2, replica="gw-1")
        self.assertEqual(store.finish("c-set", "settled", 80), 1)
        self.assertEqual(store.usage(key)["used"], 80)

        # Orphaned reserved call on crash is swept into ambiguous (stays charged at reserved)
        store.reserve(row, "c-crash", 250, now, max_inflight=2, replica="gw-1")
        self.assertEqual(store.sweep("gw-1"), 1)
        self.assertEqual(store.usage(key)["used"], 80 + 250)
        self.assertEqual(store.usage(key)["inflight"], 0)
        self.assertEqual(store.stats()["unreconciled"], 1)

        # Reconcile settles ambiguous call to provider billing truth
        self.assertEqual(store.reconcile("c-crash", 50), 1)
        self.assertEqual(store.usage(key)["used"], 80 + 50)
        self.assertEqual(store.stats()["unreconciled"], 0)

    def test_rate_limit_counts_every_call_of_the_last_minute(self):
        store = SQLiteStore(self.db_path)
        self.addCleanup(store.close)
        row = store.get_key(store.issue_key(sandbox_id="sbx-1", task_id="task-1", data_class="internal",
                                            budget_tokens=500, models=["coder"], rpm=2))
        now = time.time()

        def call(name, at):
            store.reserve(row, name, 1, at, max_inflight=1, replica="gw-1")
            store.finish(name, "settled", 1)
        call("a", now)
        call("b", now + 59)
        with self.assertRaises(Refused) as ctx:  # finished calls still count
            call("c", now + 59.5)
        self.assertEqual((ctx.exception.status, ctx.exception.code), (429, "rate_limited"))
        call("d", now + 60.5)  # "a" has left the window


class GatewayServerFunctionalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mock_up = _MockUpstream(mode="openai")
        self.addCleanup(self.mock_up.close)
        self.local_up = _MockUpstream(mode="local-openai")
        self.addCleanup(self.local_up.close)
        self.anth_up = _MockUpstream(mode="anthropic")
        self.addCleanup(self.anth_up.close)

        self.db_path = os.path.join(self.tmp.name, "gw.db")
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.admin_sock = os.path.join(self.tmp.name, "admin.sock")
        self.barrier_sock = os.path.join(self.tmp.name, "collector.sock")

        class _ReadyBarrier(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"ready":true,"quarantined":false,"gap":false}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._barrier_srv = publish_unix_server(self.barrier_sock, _ReadyBarrier)
        self._barrier_thr = threading.Thread(
            target=self._barrier_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._barrier_thr.start()
        self.addCleanup(self._stop_barrier)

        self.store = SQLiteStore(self.db_path)
        self.addCleanup(self.store.close)

        cfg = _base_config(self.mock_up.port, self.local_up.port, self.anth_up.port)
        self.svc = GatewayService(
            config=cfg,
            store=self.store,
            replica="gw-1",
            audit_log=self.audit_path,
            barrier_socket=self.barrier_sock,
        )
        self.host, self.port = self.svc.start(
            host="127.0.0.1", port=0, admin_socket=self.admin_sock, poll_interval=0.01
        )
        self.addCleanup(self.svc.stop)

    def _stop_barrier(self):
        self._barrier_srv.shutdown()
        self._barrier_srv.server_close()
        self._barrier_thr.join(timeout=2.0)

    def _issue(self, sandbox_id="sbx-1", data_class="synthetic", budget=50000, models=None, bind_ip=None):
        payload = {
            "sandbox_id": sandbox_id,
            "task_id": "task-func",
            "data_class": data_class,
            "budget_tokens": budget,
            "models": models or ["coder"],
            "rpm": 60,
        }
        if bind_ip is not None:
            payload["bind_ip"] = bind_ip
        status, raw = _unix_req(self.admin_sock, "POST", "/admin/keys", payload)
        self.assertEqual(status, 201, raw)
        return json.loads(raw)["api_key"]

    def test_healthz_models_and_admin_plane_hygiene(self):
        # Unix socket mode is strictly 0o660 (never world-readable/writable)
        self.assertEqual(stat.S_IMODE(os.lstat(self.admin_sock).st_mode), 0o660)

        status, _, raw = _http_req(self.host, self.port, "GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"ok": True, "replica": "gw-1"})

        key = self._issue(sandbox_id="sbx-meta")
        status, _, raw = _http_req(self.host, self.port, "GET", "/v1/models", headers={"Authorization": f"Bearer {key}"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["data"], [{"id": "coder", "object": "model"}])

        # Admin GET /admin/keys never leaks raw sk-sbx-... keys
        status, raw = _unix_req(self.admin_sock, "GET", "/admin/keys")
        self.assertEqual(status, 200)
        self.assertNotIn(key.encode("utf-8"), raw)
        self.assertNotIn(b"sk-sbx-", raw)
        keys = json.loads(raw)
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["sandbox_id"], "sbx-meta")

        # Metrics endpoint exposes counters/gauges without raw secrets
        status, raw = _unix_req(self.admin_sock, "GET", "/metrics")
        self.assertEqual(status, 200)
        text = raw.decode("utf-8")
        self.assertIn("llm_gateway_active_keys 1", text)
        self.assertNotIn("sk-sbx-", text)

    def test_openai_anthropic_and_data_class_routing(self):
        # synthetic -> mock
        k_syn = self._issue(sandbox_id="sbx-syn", data_class="synthetic")
        req = {"model": "coder", "messages": [{"role": "user", "content": "hello"}], "max_tokens": 64}
        status, _, raw = _http_req(
            self.host, self.port, "POST", "/v1/chat/completions",
            headers={"Authorization": f"Bearer {k_syn}", "Content-Type": "application/json"},
            body=json.dumps(req).encode("utf-8"),
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(len(self.mock_up.received), 1)
        self.assertEqual(self.mock_up.received[0]["body"]["model"], "mock-coder-1")
        # Platform virtual key must never be forwarded to upstream
        self.assertNotIn(k_syn, json.dumps(self.mock_up.received[0]["headers"]))

        # internal -> local OpenAI-compatible server with LOCAL_AI_API_KEY
        old_local = os.environ.get("LOCAL_AI_API_KEY")
        os.environ["LOCAL_AI_API_KEY"] = "local-secret-token"
        self.addCleanup(lambda: os.environ.pop("LOCAL_AI_API_KEY", None) if old_local is None else os.environ.__setitem__("LOCAL_AI_API_KEY", old_local))
        k_int = self._issue(sandbox_id="sbx-int", data_class="internal")
        status, _, raw = _http_req(
            self.host, self.port, "POST", "/v1/chat/completions",
            headers={"Authorization": f"Bearer {k_int}", "Content-Type": "application/json"},
            body=json.dumps(req).encode("utf-8"),
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(len(self.local_up.received), 1)
        self.assertEqual(self.local_up.received[0]["body"]["model"], "local-coder")
        self.assertEqual(self.local_up.received[0]["headers"].get("authorization"), "Bearer local-secret-token")

        # cloud -> anthropic /v1/messages with x-api-key + anthropic-version
        old_anth = os.environ.get("ANTHROPIC_API_KEY")
        os.environ["ANTHROPIC_API_KEY"] = "real-anthropic-upstream-secret"
        self.addCleanup(lambda: os.environ.pop("ANTHROPIC_API_KEY", None) if old_anth is None else os.environ.__setitem__("ANTHROPIC_API_KEY", old_anth))
        k_cld = self._issue(sandbox_id="sbx-cld", data_class="cloud")
        status, _, raw = _http_req(
            self.host, self.port, "POST", "/v1/messages",
            headers={"x-api-key": k_cld, "Content-Type": "application/json"},
            body=json.dumps(req).encode("utf-8"),
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(len(self.anth_up.received), 1)
        self.assertEqual(self.anth_up.received[0]["body"]["model"], "claude-sonnet-5-5")
        self.assertEqual(self.anth_up.received[0]["headers"].get("x-api-key"), "real-anthropic-upstream-secret")
        self.assertEqual(self.anth_up.received[0]["headers"].get("anthropic-version"), "2023-06-01")
        # Intent flags extracted from Anthropic tool_use (curl + metadata IP)
        last_audit = self.svc.audit_events[-1]
        self.assertEqual(last_audit["intent_flags"], ["metadata_ip", "network_tool"])
        self.assertEqual(last_audit["gen_ai.usage.input_tokens"], 11)
        self.assertEqual(last_audit["gen_ai.usage.output_tokens"], 7)

    def test_oversize_json_keeps_reservation_after_dispatch(self) -> None:
        """The gateway may release an unsent call only before dispatch."""
        key = self._issue()
        self.svc.limits["max_response_bytes"] = 8
        req = {"model": "coder", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 32}
        status, _, raw = _http_req(
            self.host, self.port, "POST", "/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}"}, body=json.dumps(req).encode(),
        )
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(raw)["error"]["type"], "response_too_large")
        self.assertEqual(self.store.list_calls("sbx-1")[0]["state"], "ambiguous")
        self.assertTrue(self.svc.audit_events[-1]["upstream_dispatched"])
        self.assertEqual(self.store.usage(key)["used"], self.svc.audit_events[-1]["budget.reserved_tokens"])

    def test_zero_silent_failover_when_local_upstream_down(self):
        # Allocate an unused port (closed socket) for the internal local AI server
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
        s.close()
        self.svc.config["upstreams"]["local"]["base_url"] = f"http://127.0.0.1:{dead_port}/v1"

        k_int = self._issue(sandbox_id="sbx-failclosed", data_class="internal", budget=5000)
        req = {"model": "coder", "messages": [{"role": "user", "content": "private code"}], "max_tokens": 32}
        status, _, raw = _http_req(
            self.host, self.port, "POST", "/v1/chat/completions",
            headers={"Authorization": f"Bearer {k_int}", "Content-Type": "application/json"},
            body=json.dumps(req).encode("utf-8"),
        )
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(raw)["error"]["type"], "upstream_unavailable")
        # Never failed over to cloud or mock, and unsent reservation was released cleanly
        self.assertEqual(len(self.anth_up.received), 0)
        self.assertEqual(len(self.mock_up.received), 0)
        self.assertEqual(self.store.usage(k_int), {"used": 0, "open": 0, "inflight": 0, "requests": 0})
        calls = self.store.list_calls("sbx-failclosed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["state"], "released")

    def test_streaming_sse_openai_and_anthropic_usage_and_intents(self):
        # OpenAI SSE
        k_syn = self._issue(sandbox_id="sbx-sse-oai", data_class="synthetic")
        req = {"model": "coder", "messages": [{"role": "user", "content": "stream"}], "stream": True, "max_tokens": 64}
        status, hdrs, raw = _http_req(
            self.host, self.port, "POST", "/v1/chat/completions",
            headers={"Authorization": f"Bearer {k_syn}", "Content-Type": "application/json"},
            body=json.dumps(req).encode("utf-8"),
        )
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", hdrs.get("Content-Type", ""))
        self.assertIn(b"data: [DONE]", raw)
        # Gateway injects stream_options.include_usage=True
        self.assertEqual(self.mock_up.received[0]["body"].get("stream_options"), {"include_usage": True})
        self.assertEqual(self.store.usage(k_syn)["used"], 32)  # 20 + 12
        self.assertIn("network_tool", self.svc.audit_events[-1]["intent_flags"])
        # Upstream diagnostics are kept bounded: the negative draft count is dropped.
        oai = self.svc.audit_events[-1]
        self.assertEqual(oai["gen_ai.response.finish_reasons"], ["tool_calls"])
        self.assertEqual((oai["gen_ai.usage.reasoning_tokens"], oai["gen_ai.usage.cached_tokens"]), (7, 4))
        self.assertEqual(oai["upstream.timings"], {"prompt_ms": 1.5, "predicted_ms": 2.25, "ttft_ms": 1.75})
        self.assertEqual(oai["upstream.fingerprint"], "radiance-test")

        # Anthropic SSE
        k_cld = self._issue(sandbox_id="sbx-sse-anth", data_class="cloud")
        status, hdrs, raw = _http_req(
            self.host, self.port, "POST", "/v1/messages",
            headers={"x-api-key": k_cld, "Content-Type": "application/json"},
            body=json.dumps(req).encode("utf-8"),
        )
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", hdrs.get("Content-Type", ""))
        self.assertIn(b"message_stop", raw)
        self.assertEqual(self.store.usage(k_cld)["used"], 22)  # 13 + 9
        self.assertIn("ci_or_hooks", self.svc.audit_events[-1]["intent_flags"])
        self.assertNotIn("gen_ai.response.finish_reasons", self.svc.audit_events[-1])

    def test_admin_socket_unlinked_on_stop_and_reconcile_endpoint(self):
        key = self._issue(sandbox_id="sbx-rec", data_class="synthetic")
        row = self.store.get_key(key)
        self.store.reserve(row, "call-ambig", 300, time.time(), max_inflight=2, replica="gw-old")
        self.store.sweep("gw-old")

        status, raw = _unix_req(self.admin_sock, "GET", "/admin/calls?sandbox_id=sbx-rec")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)[0]["state"], "ambiguous")

        status, raw = _unix_req(self.admin_sock, "POST", "/admin/reconcile", {"call_id": "call-ambig", "actual": 42})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"updated": 1})
        self.assertEqual(self.store.usage(key)["used"], 42)

        # Stopping gateway unlinks admin Unix socket cleanly
        self.svc.stop()
        self.assertFalse(os.path.exists(self.admin_sock))


if __name__ == "__main__":
    unittest.main()
