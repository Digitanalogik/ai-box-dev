"""Host: rehearse a benchmark series with a scripted model service (no model, GPU or provider key).

  python3 -B reviews/live-benchmark/rehearse.py run --series dry1 --pilot --template VM [options of bench_series.py]
  python3 -B reviews/live-benchmark/rehearse.py probe

Everything else is real: bench_series.py, the host relay, the NIC-less VM, gVisor, seccheck, gateway, harnesses,
verifier and export check. The service holds one model at a time, counts loads and tokens as Radiance does, and drops
its prompt cache on a swap. Its replies solve S1-S5 through the harness's own shell tool and read every tool reply,
so an error shown to the model ends the session. Usage and timings are invented. Never compare them.
REHEARSE_SLOW_S=N stretches the last reply of every task over N seconds, to find clients that give up on slow models.
"""
import io
import json
import os
import sys
import time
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


SLOW_S = float(os.environ.get("REHEARSE_SLOW_S", 0))
TOTALS, REASONS = ("prompt_tokens", "generation_tokens", "prefix_cache_hits"), ("tool_calls", "stop")


class Service:
    """Stands in for http.client.HTTPConnection. Nothing leaves this process."""
    resident, loads, counters, cached = None, dict.fromkeys(bench_series.MODELS, 0), {}, {}

    def __init__(self, *_args, **_kwargs):
        self.status, self.slow, self.mime = 200, False, "application/json"

    def request(self, method, path, body=None, headers=None):
        cls = type(self)
        if path == "/health":
            names = (*bench_series.MODELS, "swift-qwen4-df2")
            data = json.dumps(dict(status="ok", models={n: "resident" if n == cls.resident else "cold" for n in names}))
        elif path == "/metrics":
            # Radiance keeps the load counts, and starts a model's token counters at zero on every load.
            data = "".join(f'radiance_fleet_loads_total{{model="{m}"}} {n}\n' for m, n in cls.loads.items())
            if cls.resident:
                data += f'radiance:client_disconnect_total{{model_name="{cls.resident}",engine="0"}} 0\n'
            for name, value in cls.counters.items():
                reason = f',finished_reason="{name}"' if name in REASONS else ""
                data += (f'vllm:{"request_success" if reason else name}_total{{model_name="{cls.resident}",engine="0"{reason}}} '
                         f"{value}\n")
        elif path != "/v1/chat/completions":
            data = "{}"
        else:
            data = self.chat(json.loads(body))
        self.data = io.BytesIO(data if isinstance(data, bytes) else data.encode())

    def chat(self, body):
        cls, model = type(self), body["model"]
        if cls.resident != model:
            cls.resident, cls.cached = model, {}
            cls.counters = dict.fromkeys(TOTALS + REASONS, 0)
            cls.loads[model] += 1
        if body.get("reasoning_effort") not in (None, *bench_series.MODELS[model]):
            self.status = 400
            return "{}"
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
            cls.counters[name] += value
        self.slow = SLOW_S > 0 and bool(tools) and len(replies) == len(PLAN)
        reply = dict(text="Checking. " * 60 if self.slow else text, chunk_size=10 if self.slow else 4096, tools=chosen)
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

    def read1(self, size=-1):
        if self.slow:  # one event at a time, and the end of the stream right after the last one
            event = self.data.readline() + self.data.readline()
            time.sleep(SLOW_S / 60 if event else 0)
            return event
        return self.read(size)

    def close(self):
        pass


if __name__ == "__main__":
    with mock.patch.dict(os.environ, AIZEN_API_KEY="sk-scripted-not-real"), mock.patch("http.client.HTTPConnection", Service):
        sys.exit(bench_series.main())
