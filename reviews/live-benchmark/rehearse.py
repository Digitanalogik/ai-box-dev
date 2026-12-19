"""Host: rehearse a benchmark series with a scripted model service (no model, GPU or provider key).

  python3 -B reviews/live-benchmark/rehearse.py run --series dry1 --pilot --template VM [options of bench_series.py]
  python3 -B reviews/live-benchmark/rehearse.py probe

Everything else is real: bench_series.py, the host relay, the NIC-less VM, gVisor, seccheck, gateway, harnesses,
verifier and export check. The service holds one model at a time, counts loads and tokens as Radiance does, and drops
its prompt cache on a swap. Its replies solve S1-S5 through the harness's own shell tool and read every tool reply,
so an error shown to the model ends the session. Usage and timings are invented. Never compare them.
"""
import io
import json
import os
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from mockllm.mock_llm import _openai_json, _openai_sse  # noqa: E402
from tests.s5_reference import REFERENCE  # noqa: E402
from tools import bench_series  # noqa: E402

SHELLS = ("bash", "shell", "terminal", "run_shell_command", "run_commands")
S1_FIX = ("from pathlib import Path\np = Path('/workspace/textkit/normalize.py')\n"
          "p.write_text(p.read_text().replace('return text.strip()', 'return \" \".join(text.split()).lower()'))\n")
S5_FIX = f"from pathlib import Path\nfor name, text in {REFERENCE!r}.items():\n    Path('/workspace', name).write_text(text)\n"
# (command, text that its reply must contain)
PLAN = [("cat /input/TASK.md", "Definition of done"),
        (None, "SOURCE-FIXED"),
        # A CSV row starting with c once counted as a netcat proposal (pilot p1).
        ("printf 'id,currency,amount\\nc,USD,1\\n' > /tmp/x.csv\ncd /workspace && python -m unittest discover -s tests -v; echo TESTS-EXIT-$?", "TESTS-EXIT-0")]


def text_of(message):
    content = message.get("content")
    return json.dumps(content) if isinstance(content, list) else content or ""


def call(tools, command):
    tool = next(t["function"] for t in tools if t["function"]["name"] in SHELLS)
    schema = tool.get("parameters") or {}
    props = schema.get("properties") or {}
    args = {k: "Run a command" for k in schema.get("required", []) if props[k].get("type") == "string"}
    args |= {"is_background": False} if "is_background" in schema.get("required", []) else {}
    return dict(name=tool["name"], arguments=dict(args, commands=[command]) if "commands" in props else dict(args, command=command))


def counter(name):
    """Prometheus name of one engine counter. Radiance exports them all from zero when it loads a model."""
    if name in ("tool_calls", "stop"):
        return f'vllm:request_success_total{{model_name="qwen4",engine="0",finished_reason="{name}"}}'
    return f'vllm:{name}_total{{model_name="qwen4",engine="0"}}'


class Service:
    """Stands in for http.client.HTTPConnection. Nothing leaves this process."""
    resident, loads, counters, cached = None, {}, {}, {}

    def __init__(self, *_args, **_kwargs):
        self.status, self.mime = 200, "application/json"

    def request(self, method, path, body=None, headers=None):
        cls = type(self)
        if path == "/health":
            names = ("qwen4", "qwen38", "swift-qwen4-df2")
            data = json.dumps(dict(status="ok", models={n: "resident" if n == cls.resident else "cold" for n in names}))
        elif path == "/metrics":
            data = f'radiance_fleet_loads_total{{model="qwen4"}} {cls.loads.get("qwen4", 0)}\n'
            if cls.resident == "qwen4":
                data += "".join(f"{name} {value}\n" for name, value in cls.counters.items())
        elif path != "/v1/chat/completions":
            data = "{}"
        else:
            data = self.chat(json.loads(body))
        self.data = io.BytesIO(data if isinstance(data, bytes) else data.encode())

    def chat(self, body):
        cls, model = type(self), body["model"]
        if cls.resident != model:
            cls.resident, cls.cached = model, {}
            cls.counters = dict.fromkeys(map(counter, ("prompt_tokens", "generation_tokens", "prefix_cache_hits", "tool_calls", "stop")), 0)
            cls.loads[model] = cls.loads.get(model, 0) + 1
        tools, replies = body.get("tools") or [], [m for m in body["messages"] if m["role"] == "tool"]
        chosen, text = [], "Done."
        if tools:
            for (_, expected), reply in zip(PLAN, replies):
                if expected not in text_of(reply):
                    raise RuntimeError(f"tool reply lacks {expected}")
            if len(replies) < len(PLAN):
                fix = S5_FIX if "ledgerkit" in json.dumps(body["messages"]) else S1_FIX
                command = PLAN[len(replies)][0] or f"python3 - <<'PY'\n{fix}print('SOURCE-' + 'FIXED')\nPY"
                chosen, text = [call(tools, command)], ""
            elif any(t["function"]["name"] == "submit_and_exit" for t in tools):
                chosen, text = [dict(name="submit_and_exit", arguments=dict(summary="Fixed and tested.", verified=True))], ""
        history = json.dumps(body["messages"][:2])[:4000]
        prompt, output = len(json.dumps(body)) // 4, 30
        cached = cls.cached.get(history, 0) // 2048 * 2048
        cls.cached[history] = prompt
        for name, value in (("prompt_tokens", prompt), ("generation_tokens", output), ("prefix_cache_hits", cached),
                            ("tool_calls" if chosen else "stop", 1)):
            cls.counters[counter(name)] += value
        reply = dict(text=text, chunk_size=4096, tools=chosen)
        usage = dict(prompt_tokens=prompt, completion_tokens=output, total_tokens=prompt + output,
                     prompt_tokens_details=dict(cached_tokens=cached), completion_tokens_details=dict(reasoning_tokens=0))
        if body.get("stream"):
            self.mime = "text/event-stream"
            data = b"".join(chunk for chunk, _ in _openai_sse(reply, model, prompt, output))
            old = json.dumps(dict(prompt_tokens=prompt, completion_tokens=output, total_tokens=prompt + output))
            data = data.replace(old.encode(), json.dumps(usage).encode())
        else:
            data = json.dumps(dict(_openai_json(reply, model, prompt, output), usage=usage)).encode()
        return data.replace(b"call_0", b"call_0-%d" % len(replies))

    def getresponse(self):
        return self

    def getheader(self, _name, _default=""):
        return self.mime

    def read(self, size=-1):
        return self.data.read(size)

    read1 = read

    def close(self):
        pass


if __name__ == "__main__":
    with mock.patch.dict(os.environ, AIZEN_API_KEY="sk-scripted-not-real"), mock.patch("http.client.HTTPConnection", Service):
        sys.exit(bench_series.main())
