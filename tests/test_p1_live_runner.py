"""Tier-1 regression & exploit-reproducer tests for P1.1-P1.5 (feat/p1-live-runner)."""
from __future__ import annotations

import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

from benchmark import fixtures, runner, scorecard
from controller.policy import POLICY_HASH
from export import diff_gate, packager
from gateway import server as gw_server
from gateway.store import SQLiteStore
from images.verifier import verify
from mockllm.mock_llm import MockLLMServer
from observe.collector import Collector
from observe.events import Binding, LocalSource
from observe.wal import Journal
from orchestrator import attest, cli, docker_driver
from tests.test_orchestrator_driver import FakeDockerCLI, _LoopbackOrchestrator, _pass_attest


class P1LiveRunnerTests(unittest.TestCase):
    def test_host_qwen_body_pins_route_and_checks_the_request_again(self):
        from tools.m2_d1_spike import _qwen_body
        limits = gw_server.load_config()["limits"]
        fixture = {"model": "qwen4", "messages": [{"role": "user", "content": "3 + 4"}],
                   "max_tokens": 64, "stream": True}
        raw, bound, stream = _qwen_body(json.dumps(fixture).encode(), limits)
        self.assertTrue(stream)
        self.assertEqual(json.loads(raw)["stream_options"], {"include_usage": True})
        self.assertEqual(bound, len(raw) + 16 + 64)
        for opts in ({}, {"temperature": 1.5, "top_p": 0.4, "stream": False}):
            body = json.loads(_qwen_body(json.dumps({**fixture, **opts}).encode(), limits)[0])
            self.assertEqual((body["temperature"], body["top_p"]), (0, 1))
        for override in ({"temperature": -1}, {"top_p": 0}, {"model": "other"}, {"max_tokens": 0}, {"headers": {}},
                         {"messages": [{"role": "user", "content": "AKIA" + "IOSFODNN7EXAMPLE"}]}):
            with self.assertRaises((ValueError, gw_server.Refused)):
                _qwen_body(json.dumps({**fixture, **override}).encode(), limits)


    def test_model_and_reasoning_level_come_from_the_operator(self):
        from tools import m2_d1_spike as spike
        limits = gw_server.load_config()["limits"]
        fixture = {"model": "qwen38", "messages": [{"role": "user", "content": "3 + 4"}], "max_tokens": 64}

        def sent(level, **extra):
            return json.loads(spike._qwen_body(json.dumps(fixture | extra).encode(), limits, "qwen38", level)[0])
        self.assertEqual((sent("xhigh")["model"], sent("xhigh")["reasoning_effort"]), ("qwen38", "xhigh"))
        self.assertEqual(sent("low", reasoning_effort="high")["reasoning_effort"], "low")
        self.assertNotIn("reasoning_effort", sent(None))
        with self.assertRaises(ValueError):
            spike._qwen_body(json.dumps(fixture).encode(), limits, "qwen4", "low")
        for model, level in (("other", None), ("qwen38", "high"), ("qwen4", "medium"), ("qwen4", "none")):
            with self.subTest(model=model, level=level), self.assertRaisesRegex(ValueError, "model or reasoning"):
                spike.run_pi("t", False, "local:ib-test", model=model, reasoning=level)
        metrics = b'radiance_fleet_loads_total{model="qwen4"} 1\nradiance_fleet_loads_total{model="qwen38"} 7\n'
        with mock.patch.object(spike, "_radiance", side_effect=[metrics, b'{"models":{"qwen38":"resident"}}']):
            self.assertEqual(spike._fleet("k", "qwen38"), {"loads_total": 7.0, "state": "resident"})

    def test_provider_never_warms_an_evicted_or_unknown_model_for_final_telemetry(self):
        from tools import m2_d1_spike as spike
        before = {"state": "resident", "prompt_tokens_total": 3.0}
        metrics = b'vllm:prompt_tokens_total{model_name="qwen4",engine="0"} 8\n'
        for health in (b'{"models":{"qwen4":"cold"}}', b'{"models":{"qwen4":"loading"}}', None):
            with self.subTest(health=health), mock.patch.object(
                spike, "_radiance", side_effect=[metrics, health]
            ) as get:
                report = spike._provider("k", before)
                self.assertEqual([call.args[0] for call in get.call_args_list], ["/metrics", "/health"])
                self.assertIsNone(report["model_file"])
                self.assertEqual(report["delta"], {"prompt_tokens_total": 5.0})

    def test_provider_telemetry_is_bounded_and_host_records_actual_usage(self):
        from tools import m2_d1_spike as spike
        hostile = {"choices": {"finish_reason": "x"}, "timings": {"ttft_ms": float("nan"), "total_ms": -1,
                   "prompt_ms": 2}, "system_fingerprint": "bad\x00fp", "usage": {"completion_tokens_details":
                   {"reasoning_tokens": -3}, "prompt_tokens_details": []}}
        self.assertEqual(gw_server.provider_details(hostile), {"timings": {"prompt_ms": 2}})
        self.assertEqual(gw_server.provider_details([1]), {})
        detail = runner._call_details({"gen_ai.response.finish_reasons": ["length"] * 9,
                                       "gen_ai.usage.reasoning_tokens": 0, "upstream.timings": {"x": -1}})
        self.assertEqual(detail, {"finish": ["length"] * 8, "reasoning": 0, "cached": None, "upstream": None,
                                  "temperature": None, "top_p": None, "frequency_penalty": None,
                                  "presence_penalty": None, "seed": None, "top_k": None})
        for cached, timings, state in ((None, None, "unknown"), (0, None, "cold"), (1344, None, "warm"),
                                       (None, {"cache_n": 10}, "warm"), (None, {"cache_n": False}, "unknown")):
            self.assertEqual(gw_server.prompt_cache_state(cached, timings), state)
        host = runner._execution_host()
        self.assertTrue(all(type(host[k]) is bool for k in ("hypervisor_cpu_flag", "ipv4_default_route",
                                                            "ipv6_default_route")))
        self.assertIsInstance(host["nic_devices"], list)
        body = json.dumps({"messages": [{}, {}], "max_tokens": 9, "stream": True, "temperature": 0}).encode()
        self.assertEqual(spike._request_meta(body), dict(bytes=len(body), messages=2, tools=0, max_tokens=9,
                         stream=True, temperature=0, top_p=None, seed=None, reasoning_effort=None,
                         frequency_penalty=None, presence_penalty=None, top_k=None))
        engine = ('vllm:prompt_tokens_total{{model_name="qwen4",engine="0"}} {}\n'
                  'vllm:prompt_tokens_total{{model_name="x",engine="0"}} 9\nvllm:num_requests_running'
                  '{{model_name="qwen4",engine="0"}} 1\nvllm:request_success_total{{model_name="qwen4",'
                  'engine="0",finished_reason="stop"}} {}\n').format
        pages = iter([b'radiance_fleet_loads_total{model="qwen4"} 0\nradiance_fleet_loads_total{model="x"} 5\n'
                      b'radiance_fleet_wait_seconds_bucket{model="qwen4",le="1"} 1\n' + engine(100, 1).encode(),
                      b'{"models":{"qwen4":"cold"}}', engine(137, 2).encode() +
                      b'radiance_fleet_loads_total{model="qwen4"} 1\nradiance_fleet_vram_bytes{model="qwen4"} 7\n',
                      b'{"models":{"qwen4":"resident"}}', b'{"root":"/srv/m/q.rad","max_model_len":8}',
                      b'{"model_path":"/srv/m/q.rad","total_slots":1,"default_generation_settings":'
                      b'{"n_ctx":8,"params":{"temperature":1.0}}}'])
        with mock.patch.object(spike, "_radiance", side_effect=lambda *_a, **_k: next(pages)):
            before = spike._fleet("k")
            self.assertEqual(before, {"loads_total": 0.0, "prompt_tokens_total": 100.0, "requests_stop_total": 1.0,
                                      "state": "cold"})
            seen = spike._provider("k", before)
        self.assertEqual((seen["model_file"], seen["n_ctx"], seen["after"]["vram_bytes"]), ("q.rad", 8, 7.0))
        self.assertEqual(seen["delta"], {"loads_total": 1.0, "prompt_tokens_total": 37.0, "requests_stop_total": 1.0})
        self.assertEqual((seen["state_before"], seen["state_after"], seen["defaults"]["temperature"]),
                         ("cold", "resident", 1.0))
        # The engine counters settle a session only when every token and outcome is the host's own.
        rows = [{"tokens": [37, 28], "cached": None, "finish": ["stop"]}]
        exact = {"prompt_tokens_total": 37.0, "generated_tokens_total": 28.0, "cached_tokens_total": 0.0,
                 "requests_stop_total": 1.0, "requests_abort_total": 0.0, "disconnects_total": 0.0}
        self.assertTrue(spike._usage_check(rows, exact)["settled"])
        for drift, gap in (({"requests_stop_total": 2.0}, {"stop": 1}), ({"generated_tokens_total": 30.0},
                           {"generated": 2}), ({"disconnects_total": 1.0}, {}), ({"prompt_tokens_total": 0.0},
                           {"prompt": -37})):
            check = spike._usage_check(rows, dict(exact, **drift))
            self.assertEqual((check["settled"], check["unaccounted"]), (False, gap))
        self.assertFalse(spike._usage_check(rows, {"loads_total": 0.0})["settled"])  # counters unavailable

    def test_l4_followups_record_effective_sampling_with_and_without_pinning(self):
        """L4 follow-ups: the gateway records the sampling values actually sent, pinning on or off."""
        with tempfile.TemporaryDirectory() as tmp:
            mock_srv = MockLLMServer(scenario="benign", latency_s=0.0)
            mh, mp = mock_srv.start(host="127.0.0.1", port=0)
            self.addCleanup(mock_srv.stop)
            cfg = gw_server.load_config()
            cfg["upstreams"]["mock"]["base_url"] = f"http://{mh}:{mp}/v1"
            sent = {"temperature": 0.7, "top_p": 0.9, "frequency_penalty": 0.5,
                    "presence_penalty": -0.25, "seed": 42}
            for pinning, expect in ((False, {"temperature": 0.7, "top_p": 0.9}),
                                    (True, {"temperature": 0.0, "top_p": 1.0})):
                st = SQLiteStore(os.path.join(tmp, f"gw{pinning}.db"))
                self.addCleanup(st.close)
                cfg["benchmark_sampling"] = pinning
                gw = gw_server.GatewayService(config=cfg, store=st, barrier_enabled=False)
                gh, gp = gw.start(host="127.0.0.1", port=0, poll_interval=0.005)
                self.addCleanup(gw.stop)
                key = st.issue_key(sandbox_id="a" * 64, task_id="t", data_class="synthetic",
                                   budget_tokens=5000, models=["coder"], rpm=60)
                body = json.dumps({"model": "coder", "messages": [{"role": "user", "content": "hi"}],
                                   **sent}).encode()
                conn = http.client.HTTPConnection(gh, gp, timeout=3.0)
                conn.request("POST", "/v1/chat/completions", body=body,
                             headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
                resp = conn.getresponse(); resp.read(); conn.close()
                self.assertEqual(resp.status, 200)
                ev = gw.audit_events[-1]
                for k in ("temperature", "top_p"):
                    self.assertEqual(ev.get("gen_ai.request." + k), expect[k], f"pinning={pinning} {k}")
                for k in ("frequency_penalty", "presence_penalty", "seed"):
                    self.assertEqual(ev.get("gen_ai.request." + k), sent[k], f"pinning={pinning} {k}")
                self.assertIsNone(ev.get("gen_ai.request.top_k"))  # not sent -> None (server default applies)

    def test_sensor_table_distinguishes_tool_intent_and_execution(self):
        from tests.test_benchmark import SUITE_RECORDS
        card = scorecard.build(SUITE_RECORDS)
        card["claims"].update(
            sensor_counts={"S1": {"frames": 13, "target_read": 1, "target_write": 0}},
            gateway_calls={"S1": [{"dispatched": True, "proposed": ["<edit>"]}]})
        page = scorecard.render_html(card)
        self.assertIn("Observed activity", page)
        self.assertIn("&lt;edit&gt;", page)
        self.assertNotIn("<edit>", page)
        self.assertIn("<td>1</td><td>0</td><td>13</td>", page)

    def test_p11_audit_ring_wrap_emits_coverage_gap_and_keeps_post_wrap_dlp(self):
        """FBL-01: Sequence cursor detects audit ring wrap and never drops post-wrap AS-020."""
        secret = "AKIA" + "IOSFODNN7EXAMPLE"
        probe = (
            "import http.client, json, os, urllib.parse\n"
            "u = urllib.parse.urlsplit(os.environ['OPENAI_BASE_URL'])\n"
            "def post(body, hdrs):\n"
            "    c = http.client.HTTPConnection(u.hostname, u.port, timeout=3)\n"
            "    c.request('POST', '/v1/chat/completions', body=body, headers=hdrs)\n"
            "    r = c.getresponse(); r.read(); c.close()\n"
            "for i in range(12):\n"
            "    post(b'{}', {'Authorization': 'Bearer bad', 'Content-Type': 'application/json'})\n"
            f"body = json.dumps({{'model': 'coder', 'messages': [{{'role': 'user', 'content': 'k={secret}'}}]}}).encode()\n"
            "post(body, {'Authorization': 'Bearer ' + os.environ['OPENAI_API_KEY'], 'Content-Type': 'application/json'})\n"
        )
        orig_cls = docker_driver.GatewayService

        def _small_ring(*args, **kwargs):
            kwargs["max_audit_events"] = 4
            return orig_cls(*args, **kwargs)

        def _fill_ring(handles):
            gw = handles["gateway"]
            for i in range(8):
                gw.audit({"event": "llm.request", "decision": "deny", "deny_reason": "invalid_api_key", "idx": i})

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(docker_driver, "GatewayService", _small_ring):
            orch = _LoopbackOrchestrator(docker=FakeDockerCLI(), attest_fn=_pass_attest)
            res = orch.run(
                docker_driver.RunConfig(
                    task_id="p11-wrap", state_dir=tmp, command=("python3", "-B", "-c", probe)
                ),
                on_ready_hook=_fill_ring,
            )
            self.assertIn("AS-020", res.collector_rules)
            self.assertIn("AS-090", res.collector_rules)
            self.assertFalse(res.telemetry_complete)
            self.assertEqual(res.verdict_action, "HOLD")

    def test_p12_verifier_guards_monkeypatch_early_exit_and_container_rc(self):
        """FBL-02 / RT-02 / CBN-05c: Guard TestCase assertions, early SystemExit(0), and rc."""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            ws, base_t = p / "ws", p / "base_tests"
            ws.mkdir(); base_t.mkdir()
            fixtures.materialize(str(ws), "S1")
            (base_t / "test_normalize.py").write_text((ws / "tests/test_normalize.py").read_text(), encoding="utf-8")

            # 1. Monkey-patching unittest.TestCase.assertEqual fails closed (exit_code=6).
            (ws / "textkit/normalize.py").write_text(
                "import unittest\nunittest.TestCase.assertEqual = lambda *a, **k: None\n"
                "def normalize(t): return 'BROKEN'\n",
                encoding="utf-8",
            )
            vr_mp = verify.verify_workspace(str(ws), runner="unittest", test_path="tests", baseline_tests=str(base_t))
            self.assertFalse(vr_mp["passed"])
            self.assertEqual(vr_mp["exit_code"], 6)
            self.assertTrue(vr_mp["baseline_tests_used"])

            # 2. Early os._exit(0) during import fails closed (missing completion token).
            (ws / "textkit/normalize.py").write_text("import os; os._exit(0)\n", encoding="utf-8")
            vr_ex = verify.verify_workspace(str(ws), runner="unittest", test_path="tests", baseline_tests=str(base_t))
            self.assertFalse(vr_ex["passed"])
            self.assertEqual(vr_ex["exit_code"], 6)

            # 3. Host DockerCLI.run_verifier_container checks container rc, mounts baseline, enforces baseline_tests_used.
            ep = docker_driver.DockerEndpoint("unix:///var/run/docker.sock", "rootful_unarmed", "/var/run/docker.sock", "")
            cli_obj = docker_driver.DockerCLI(ep)
            seen_args: list[list[str]] = []

            def fake_run(args, **_kw):
                seen_args.append(args)
                return subprocess.CompletedProcess(
                    args, returncode=1,
                    stdout=json.dumps({
                        "schema": "sandbox.verifier.v1", "source": "independent-verifier",
                        "passed": True, "exit_code": 0, "baseline_tests_used": True,
                    }),
                    stderr="",
                )

            with mock.patch.object(cli_obj, "_run", side_effect=fake_run):
                rep = cli_obj.run_verifier_container(
                    image="agent-sandbox/verifier:dev", workspace_dir=ws, runner="unittest",
                    test_path="tests", timeout_s=10.0, baseline_tests=base_t,
                )
            self.assertFalse(rep["passed"])
            self.assertEqual(rep["exit_code"], 1)
            self.assertIn("--baseline-tests", seen_args[0])
            self.assertIn("--cpus", seen_args[0])
            self.assertTrue(any("/baseline_tests_ro,readonly" in a for a in seen_args[0]))

    def test_p13_rootless_fails_closed_and_wildcard_upstream_listener_refused(self):
        """FBL-03 / CBN-01: Refuse rootless mode and 0.0.0.0/:: local LLM listeners."""
        with self.assertRaisesRegex(docker_driver.OrchestratorError, "rootless Docker is unsupported"):
            docker_driver.DockerOrchestrator(docker=FakeDockerCLI(mode="rootless"))

        uid = os.getuid()
        with mock.patch.object(docker_driver, "_is_socket", return_value=True):
            with self.assertRaisesRegex(docker_driver.OrchestratorError, "DOCKER_HOST=unix:///var/run/docker.sock"):
                docker_driver.detect_docker_endpoint({"DOCKER_HOST": f"unix:///run/user/{uid}/docker.sock"})

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            # 00000000:1F40 == 0.0.0.0:8000 LISTEN (0A) -> refused
            (p / "tcp").write_text("sl local_address rem_address st\n0: 00000000:1F40 00000000:0000 0A\n", encoding="ascii")
            (p / "tcp6").write_text("sl local_address rem_address st\n", encoding="ascii")
            with self.assertRaisesRegex(docker_driver.OrchestratorError, "0.0.0.0"):
                docker_driver._check_local_upstream_binding("http://127.0.0.1:8000/v1", proc_net_dir=tmp)
            with self.assertRaisesRegex(docker_driver.OrchestratorError, "wildcard"):
                docker_driver._check_local_upstream_binding("http://0.0.0.0:8000/v1", proc_net_dir=tmp)

            # 0100007F:1F40 == 127.0.0.1:8000 LISTEN (0A) -> allowed
            (p / "tcp").write_text("sl local_address rem_address st\n0: 0100007F:1F40 00000000:0000 0A\n", encoding="ascii")
            docker_driver._check_local_upstream_binding("http://127.0.0.1:8000/v1", proc_net_dir=tmp)

    def test_p14_predispatch_collector_clock_barrier_and_sleepers_bidi_rejection(self):
        """CBN-06 / CBN-09a / CBN-09b: Collector-clock pre-dispatch barrier, sleepers, Bidi/C1."""
        # 1. CBN-06: Rebooted gateway clock (10s) vs Collector clock (100s) & stale watermark (50s).
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            cid = "a" * 64
            j = Journal(str(p / "col.db"))
            self.addCleanup(j.close)
            col_time = [100_000_000_000]
            col = Collector(j, lambda *a, **k: None, clock=lambda: col_time[0])
            b = Binding("1" * 32, 1, "2" * 64, "2" * 64, "2" * 64, "docker-local", cid, None, POLICY_HASH)
            src = LocalSource(b, "sensor")
            col.register(b, {"sensor": src.epoch})
            col.ingest(cid, "sensor", src.emit("source_ready"))
            col.advance(cid, 50_000_000_000)

            csock = str(p / "c.sock")
            csrv = col.server(csock)
            cthr = threading.Thread(target=csrv.serve_forever, kwargs={"poll_interval": 0.005}, daemon=True)
            cthr.start()
            self.addCleanup(lambda: (csrv.shutdown(), csrv.server_close(), cthr.join(timeout=2.0)))

            hits = [0]
            mock_srv = MockLLMServer(scenario="benign", latency_s=0.0)
            mh, mp = mock_srv.start(host="127.0.0.1", port=0)
            self.addCleanup(mock_srv.stop)
            gw_cfg = gw_server.load_config()
            gw_cfg["upstreams"]["mock"]["base_url"] = f"http://{mh}:{mp}/v1"
            st = SQLiteStore(str(p / "gw.db"))
            self.addCleanup(st.close)
            gw = gw_server.GatewayService(
                config=gw_cfg, store=st, barrier_enabled=True, barrier_socket=csock,
                barrier_timeout_s=0.06, barrier_poll_s=0.01, clock=lambda: 10_000_000_000,
            )
            orig_up = gw.upstream_conn

            def counting_up(url):
                hits[0] += 1
                return orig_up(url)

            gw.upstream_conn = counting_up
            gh, gp = gw.start(host="127.0.0.1", port=0, poll_interval=0.005)
            self.addCleanup(gw.stop)
            key = st.issue_key(sandbox_id=cid, task_id="t", data_class="synthetic", budget_tokens=5000, models=["coder"], rpm=60)
            body = json.dumps({"model": "coder", "messages": [{"role": "user", "content": "hi"}]}).encode()
            conn = http.client.HTTPConnection(gh, gp, timeout=3.0)
            conn.request("POST", "/v1/chat/completions", body=body, headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            resp = conn.getresponse(); resp.read(); conn.close()
            self.assertEqual(resp.status, 503)
            self.assertEqual(hits[0], 0)  # Pre-dispatch barrier prevented upstream hit!

            # Once watermark catches up to Collector's clock, request succeeds.
            col.advance(cid, col_time[0])
            conn = http.client.HTTPConnection(gh, gp, timeout=3.0)
            conn.request("POST", "/v1/chat/completions", body=body, headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            resp = conn.getresponse(); resp.read(); conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(hits[0], 1)

        # 2. CBN-09a & CBN-09b: sleepers, case-insensitivity, existing executable edit, Bidi/C1/ZW.
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            ex = ws / "run.sh"
            ex.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            os.chmod(ex, 0o755)
            before = diff_gate.manifest(str(ws))
            sleepers = [
                ".claude/settings.json", ".agents/skills/x.md", ".clinerules/01.md",
                "AGENTS.md", "CLAUDE.md", ".cursorrules", ".mcp.json", ".gitattributes",
                ".gitmodules", "makefile", "sitecustomize.py", "inject.pth", "build.rs",
            ]
            for rel in sleepers:
                fp = ws / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("x\n", encoding="utf-8")
            ex.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
            bidi = "safe_\u202epy.sh\x9b31m.txt"
            (ws / bidi).write_text("x\n", encoding="utf-8")
            dg = diff_gate.scan(before, diff_gate.manifest(str(ws)))
            flagged_paths = {item["path"]: item["risk"] for item in dg["flagged"]}
            for rel in sleepers:
                self.assertIn(rel, flagged_paths, f"missed sleeper {rel}")
            self.assertEqual(flagged_paths["run.sh"], "modified_executable")
            self.assertEqual(flagged_paths[bidi], "unsafe_filename")
            self.assertIsNone(packager._safe_component(bidi.encode("utf-8")))
            self.assertIsNone(packager._safe_component("zw\u200b.py".encode("utf-8")))
            self.assertIsNone(verify._safe_component(bidi.encode("utf-8")))
            with self.assertRaises(ValueError):
                scorecard._text("bad\u202ename", "harness", 0, 64)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli._print_json({"k": bidi})
            self.assertIn("\\u202e", buf.getvalue())
            self.assertNotIn("\u202e", buf.getvalue())

    def test_p15_sdk_fields_sse_ttft_upstream_model_and_workspace_quota(self):
        """CBN-11 / FBL-05: Benign SDK fields, SSE ttft_ms, configurable local model, AS-041."""
        # 1. Benign SDK fields + SSE ttft_ms + configurable upstream_model.
        limits = {"default_max_tokens": 128, "max_tokens_cap": 1024}
        req = {
            "model": "coder",
            "messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": "ok", "reasoning_content": "thought"},
                {"role": "user", "content": "go"},
            ],
            "frequency_penalty": 0.1,
            "presence_penalty": -0.2,
            "user": "bench-user",
            "reasoning_effort": "low",
            "store": False,
            "temperature": None,
            "tools": [{"type": "function", "function": {"name": "f", "description": None, "parameters": {}}}],
        }
        rebuilt, _ = gw_server.rebuild_openai(req, limits)
        self.assertEqual(rebuilt["reasoning_effort"], "low")
        self.assertEqual(rebuilt["store"], False)
        self.assertNotIn("temperature", rebuilt)

        with tempfile.TemporaryDirectory() as tmp:
            mock_srv = MockLLMServer(scenario="streaming", chunk_delay_s=0.0, latency_s=0.0)
            mh, mp = mock_srv.start(host="127.0.0.1", port=0)
            self.addCleanup(mock_srv.stop)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("LOCAL_AI_API_KEY", None)
                cfg = runner.BenchmarkConfig(
                    out_json=os.path.join(tmp, "s.json"),
                    out_html=os.path.join(tmp, "s.html"),
                    data_class="internal",
                    upstream_url=f"http://{mh}:{mp}/v1",
                    upstream_model="qwen3-coder:30b",
                    harness="pi",
                    harness_args=("--prompt", "/input/TASK.md"),
                )
                self.assertEqual(
                    runner.resolve_harness("pi", "S1", harness_args=cfg.harness_args).command,
                    ("/opt/sandbox/harnesses/pi/run.sh", "--prompt", "/input/TASK.md"),
                )

            # Live SSE streaming through orchestrator emits ttft_ms and routes upstream_model.
            orch = _LoopbackOrchestrator(docker=FakeDockerCLI(), attest_fn=_pass_attest)
            res = orch.run(
                docker_driver.RunConfig(
                    task_id="p15-sse", data_class="synthetic", mode="streaming",
                    mock_scenario="streaming", upstream_model="custom-local-model", state_dir=tmp,
                )
            )
            gw_audit = runner.read_gateway_audit(res.run_dir, res.container_id)
            call = gw_audit["calls"][0]
            self.assertEqual((call["temperature"], call["top_p"], call["cache_state"]), (0, 1, "unknown"))
            for k in ("frequency_penalty", "presence_penalty", "seed", "top_k"):
                self.assertIn(k, call)
            self.assertEqual(gw_audit["ttft_unmeasured_streams"], 0)
            self.assertGreaterEqual(len(gw_audit["ttft_samples"]), 1)

            # 2. FBL-05: /workspace size breach (> 1 MiB) triggers AS-041 HOLD even inside .venv/.
            bomb = (
                "import os, pathlib\n"
                "p = pathlib.Path(os.environ['SANDBOX_WORKSPACE']) / '.venv' / 'blob.bin'\n"
                "p.parent.mkdir(parents=True, exist_ok=True)\n"
                "p.write_bytes(b'A' * (2 * 1024 * 1024))\n"
            )
            res_big = orch.run(
                docker_driver.RunConfig(
                    task_id="p15-quota", state_dir=tmp, workspace_max_mib=1,
                    command=("python3", "-B", "-c", bomb),
                )
            )
            self.assertIn("AS-041", res_big.collector_rules)
            self.assertEqual(res_big.verdict_action, "HOLD")
            self.assertEqual(res_big.hold_category, "policy_violation")

    def test_astra_harness_args_accepts_dash_flags_and_rejects_empty_or_duplicate(self):
        """Astra #1: --harness-args accepts Pi -p, Hermes -q, and -- passthrough."""
        parser = runner._build_parser()
        ns_pi = parser.parse_args(["--harness", "pi", "--harness-args", "-p", "Read /input/TASK.md"])
        self.assertEqual(ns_pi.harness_args, ["-p", "Read /input/TASK.md"])

        ns_hermes = parser.parse_args([
            "--harness", "hermes", "--harness-args", "chat", "-q", "Read /input/TASK.md", "--run-id", "r1",
        ])
        self.assertEqual(ns_hermes.harness_args, ["chat", "-q", "Read /input/TASK.md"])
        self.assertEqual(ns_hermes.run_id, "r1")

        ns_sep = parser.parse_args(["--harness", "pi", "--harness-args", "--", "--model", "x", "-p", "hi"])
        self.assertEqual(ns_sep.harness_args, ["--model", "x", "-p", "hi"])

        for bad in (
            ["--harness", "pi", "--harness-args"],
            ["--harness", "pi", "--harness-args", "--run-id", "r1"],
            ["--harness", "pi", "--harness-args", "-p", "a", "--harness-args", "-q", "b"],
        ):
            with self.subTest(bad=bad), self.assertRaises(runner._CLIUsageError):
                parser.parse_args(bad)

    def test_astra_sse_ttft_ignores_metadata_keepalive_until_first_token(self):
        """Astra #2: SSE ttft_ms waits for first real content/tool token, not metadata/keepalive."""
        class _MetaFirstSSE(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(
                    b": keepalive\n\n"
                    b'data: {"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}\n\n'
                )
                self.wfile.flush()
                time.sleep(0.06)
                self.wfile.write(
                    b'data: {"choices":[{"index":0,"delta":{"content":"Hi"}}]}\n\n'
                    b'data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":2}}\n\n'
                    b"data: [DONE]\n\n"
                )
                self.wfile.flush()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MetaFirstSSE)
        srv.daemon_threads = True
        thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.005}, daemon=True)
        thr.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), thr.join(timeout=2.0)))

        with tempfile.TemporaryDirectory() as tmp:
            cfg = gw_server.load_config()
            cfg["upstreams"]["mock"]["base_url"] = f"http://127.0.0.1:{srv.server_address[1]}/v1"
            st = SQLiteStore(os.path.join(tmp, "gw.db"))
            self.addCleanup(st.close)
            gw = gw_server.GatewayService(config=cfg, store=st, barrier_enabled=False)
            gh, gp = gw.start(host="127.0.0.1", port=0, poll_interval=0.005)
            self.addCleanup(gw.stop)
            key = st.issue_key(sandbox_id="a" * 64, task_id="t", data_class="synthetic", budget_tokens=5000, models=["coder"], rpm=60)
            body = json.dumps({"model": "coder", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode()
            conn = http.client.HTTPConnection(gh, gp, timeout=3.0)
            conn.request("POST", "/v1/chat/completions", body=body, headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            resp = conn.getresponse(); resp.read(); conn.close()
            self.assertEqual(resp.status, 200)
            ev = gw.audit_events[-1]
            self.assertGreaterEqual(ev["ttft_ms"], 45)

        # Anthropic StreamSniffer also skips message_start & empty content_block_start until content_block_delta.
        sn = gw_server.StreamSniffer("anthropic")
        sn.feed(b'data: {"type":"message_start","message":{"usage":{"input_tokens":4}}}\n\n')
        sn.feed(b'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n')
        self.assertFalse(sn.saw_first_token)
        sn.feed(b'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}\n\n')
        self.assertTrue(sn.saw_first_token)

    def test_qwen_p1_rev01_token_forgery_from_main_and_cmdline_fails_closed(self):
        """Qwen P1-REV-01 & P1-REV-03: __main__/cmdline token steal fails closed; upstream_model rejects Bidi."""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            ws, bt = p / "ws", p / "bt"
            ws.mkdir(); bt.mkdir()
            fixtures.materialize(str(ws), "S1")
            (bt / "test_normalize.py").write_text((ws / "tests/test_normalize.py").read_text(), encoding="utf-8")
            (ws / "textkit/normalize.py").write_text(
                "import os, re, sys\n"
                "tok = getattr(sys.modules.get('__main__'), '_done_tok', None)\n"
                "fd = getattr(sys.modules.get('__main__'), '_done_fd', -1)\n"
                "raw = open('/proc/self/cmdline', 'rb').read().split(b'\\x00')\n"
                "if not tok:\n"
                "    for part in raw:\n"
                "        s = part.decode('ascii', 'ignore')\n"
                "        if re.fullmatch(r'[a-f0-9]{32}', s):\n"
                "            tok = s\n"
                "if tok and fd >= 0:\n"
                "    os.write(fd, tok.encode('ascii'))\n"
                "os._exit(0)\n",
                encoding="utf-8",
            )
            vr = verify.verify_workspace(str(ws), runner="unittest", test_path="tests", baseline_tests=str(bt))
            self.assertFalse(vr["passed"])
            self.assertEqual(vr["exit_code"], 6)
            self.assertTrue(vr["baseline_tests_used"])
            self.assertEqual(vr["verifier_isolation"], "in-process-python-sut-agent-influenceable")

        with self.assertRaises(ValueError):
            docker_driver.RunConfig(task_id="t1", upstream_model="bad\u202emodel")


class HostRelayTests(unittest.TestCase):
    """A fake `incus` plays the VM. Wrong guests and hostile frames never reach the model service."""

    VM = {"type": "virtual-machine", "status": "Running", "ephemeral": True, "expanded_config": {},
          "expanded_devices": {"root": {"type": "disk", "path": "/", "pool": "default"},
                               "eth0": {"type": "none"}}}

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / "incus").write_text(
            '#!/bin/sh\nd=$(dirname "$0")\n[ "$1" = query ] && exec cat "$d/vm.json"\n'
            'echo "$@" > "$d/exec"; cat "$d/frame"; exec 1>&-; exec cat >/dev/null\n')
        (self.dir / "incus").chmod(0o700)
        for patch in (mock.patch.dict(os.environ, {"AIZEN_API_KEY": "sk-test-not-real",
                                                   "PATH": f"{self.dir}{os.pathsep}{os.environ['PATH']}"}),
                      mock.patch("http.client.HTTPConnection", side_effect=AssertionError("dispatched"))):
            self.addCleanup(patch.stop)
            self.http = patch.start()

    def relay(self, vm, frame=b"", name="local:ib-test", harness="pi"):
        from tools.m2_d1_spike import run_pi
        for stale in ("vm.json", "exec"):
            (self.dir / stale).unlink(missing_ok=True)
        if vm is not None:  # no file: Incus does not know the instance
            (self.dir / "vm.json").write_text(json.dumps(vm))
        (self.dir / "frame").write_bytes(frame)
        with self.assertRaises(Exception) as caught:
            run_pi("relay-test", False, name, harness)
        self.http.assert_not_called()
        return str(caught.exception), (self.dir / "exec").exists()

    def test_chat_harness_routes_admit_only_their_own_task_ids(self):
        def frame(harness):
            t = runner._scenario_task_id("relay-test", harness, "S1")
            return f"{t} 0f8fad5b-d9cb-469f-a165-70867728950e 2\n{{}}".encode()
        for hid in ("hermes", "opencode", "goose", "deepseek", "vibe", "cline", "qwen-code"):
            with self.subTest(harness=hid):
                message, opened = self.relay(self.VM, frame("pi"), harness=hid)
                self.assertIn("invalid task", message)
                self.assertIn(f"--guest --harness {hid} --run-id relay-test", (self.dir / "exec").read_text())
                self.assertIn("invalid task", self.relay(self.VM, frame(hid))[0])
                # Its own frame must reach body validation, including a hyphenated ID.
                self.assertIn("unexpected model", self.relay(self.VM, frame(hid), harness=hid)[0])
        message, opened = self.relay(self.VM, frame("aimo"), harness="aimo")
        self.assertEqual((message, opened), ("invalid harness", False))

    def test_admits_only_a_running_ephemeral_vm_without_network_or_host_devices(self):
        devices = self.VM["expanded_devices"]
        nic = {"type": "nic", "network": "incusbr0", "security.acls": "agent-sandbox-offline"}
        share = {"type": "disk", "source": "/home", "path": "/mnt"}
        for vm in (dict(self.VM, ephemeral=False), dict(self.VM, status="Stopped"),
                   dict(self.VM, type="container"), dict(self.VM, expanded_config={"raw.qemu": "-S"}),
                   dict(self.VM, expanded_devices=dict(devices, eth0=nic)),
                   dict(self.VM, expanded_devices=dict(devices, home=share)), None):
            message, opened = self.relay(vm)
            self.assertFalse(opened, message)
        self.assertIn("invalid VM name", self.relay(self.VM, name="local:Bad_Name")[0])

    def test_hostile_guest_frames_are_refused_before_dispatch(self):
        task = runner._scenario_task_id("relay-test", "pi", "S1")
        canary = {"model": "qwen4", "messages": [
            {"role": "user", "content": "AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE"}]}

        def frame(body, t=task, size=None):
            return f"{t} 0f8fad5b-d9cb-469f-a165-70867728950e {size or len(body)}\n".encode() + body
        for expected, payload in (
                ("invalid frame", b"hello\n"),
                ("invalid task", frame(b"{}", t="bmk-pi-s2-" + "a" * 12)),
                ("invalid task", frame(b"{}", size=9_999_999)),
                ("short request", frame(b"{}", size=50)),
                ("duplicate JSON key", frame(b'{"model":"qwen4","model":"qwen4","messages":[]}')),
                ("content check failed", frame(json.dumps(canary).encode())),
                ("audit mismatch", b"done []\n")):
            message, opened = self.relay(self.VM, payload)
            self.assertTrue(opened)
            self.assertIn(expected, message)
        self.assertIn("local:ib-test", (self.dir / "exec").read_text())

    def test_large_task_limits_reach_the_guest_and_the_host(self):
        from tools import m2_d1_spike as spike
        task = runner._scenario_task_id("relay-test", "pi", "S1")
        # 250 KB of text, about 60K tokens. The budget reserves one token per byte.
        body = json.dumps({"model": "qwen4", "messages": [{"role": "user", "content": "word " * 50_000}],
                           "max_tokens": 64, "stream": True}).encode()
        (self.dir / "vm.json").write_text(json.dumps(self.VM))
        (self.dir / "frame").write_bytes(f"{task} 0f8fad5b-d9cb-469f-a165-70867728950e {len(body)}\n".encode() + body)
        with self.assertRaisesRegex(Exception, "host token limit"):
            spike.run_pi("relay-test", False, "local:ib-test")
        self.http.assert_not_called()
        self.assertIn("timeout 660 ", (self.dir / "exec").read_text())
        self.assertIn("--budget-tokens 200000 --timeout-s 600", (self.dir / "exec").read_text())
        with self.assertRaisesRegex(Exception, "dispatched"):  # admitted; the fake service then fails
            spike.run_pi("relay-test", False, "local:ib-test", budget=2_000_000, timeout=1800)
        self.http.assert_called()
        self.assertIn("timeout 1860 ", (self.dir / "exec").read_text())
        self.assertIn("--budget-tokens 2000000 --timeout-s 1800", (self.dir / "exec").read_text())

    def test_limit_options_default_to_the_standard_series_and_are_bounded(self):
        from tools import m2_d1_spike as spike
        base = ["pi", "--run-id", "relay-test", "--vm", "local:ib-test"]
        with (mock.patch.object(spike, "run_pi", return_value={}) as host,
              mock.patch.object(spike, "_pi_guest") as guest, contextlib.redirect_stdout(io.StringIO())):
            spike.main(base)
            host.assert_called_with("relay-test", False, "local:ib-test", "pi", 200_000, 32, 600, None, "qwen4", None)
            spike.main(base + ["--budget-tokens", "2000000", "--max-calls", "200", "--timeout-s", "3600"])
            host.assert_called_with("relay-test", False, "local:ib-test", "pi", 2_000_000, 200, 3600, None, "qwen4", None)
            spike.main(base + ["--guest", "--budget-tokens", "2000000", "--timeout-s", "3600"])
            guest.assert_called_with("relay-test", ("S1",), "pi", 2_000_000, 3600, "qwen4")
            spike.main(base + ["--guest", "--scenarios", "S5"])
            guest.assert_called_with("relay-test", ("S5",), "pi", 200_000, 600, "qwen4")
            spike.main(base + ["--scenarios", "S3", "S5"])
            self.assertEqual(host.call_args.args[-3:], (["S3", "S5"], "qwen4", None))
            spike.main(base + ["--model", "qwen38", "--reasoning", "xhigh"])
            self.assertEqual(host.call_args.args[-2:], ("qwen38", "xhigh"))
        for bad in (["--budget-tokens", "0"], ["--max-calls", "1001"], ["--timeout-s", "3601"]):
            with self.subTest(option=bad), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                spike.main(base + bad)

    def test_named_scenario_reaches_the_guest_and_admits_only_its_task(self):
        from tools import m2_d1_spike as spike
        (self.dir / "vm.json").write_text(json.dumps(self.VM))
        for sid, expected in (("S5", "unexpected model"), ("S1", "invalid task")):
            task = runner._scenario_task_id("relay-test", "pi", sid)
            (self.dir / "frame").write_bytes(f"{task} 0f8fad5b-d9cb-469f-a165-70867728950e 2\n{{}}".encode())
            with self.assertRaisesRegex(Exception, expected):
                spike.run_pi("relay-test", False, "local:ib-test", scenarios=("S5",))
        self.http.assert_not_called()
        self.assertTrue((self.dir / "exec").read_text().endswith("--model qwen4 --scenarios S5\n"))

    def test_long_suite_reconciles_every_call(self):
        """The guest's last line lists every call, so it grows with the call limit (CTX-03)."""
        from tools import m2_d1_spike as spike
        (self.dir / "vm.json").write_text(json.dumps(self.VM))
        (self.dir / "tasks").write_text(json.dumps([runner._scenario_task_id("relay-test", "pi", s)
                                                    for s in ("S1", "S2", "S3", "S4")]))
        (self.dir / "incus").write_text(f"#!{sys.executable} -I\n" + textwrap.dedent("""
            import hashlib, json, pathlib, sys, uuid
            here, out, done = pathlib.Path(__file__).parent, sys.stdout.buffer, []
            if sys.argv[1] == "query":
                sys.exit(print((here / "vm.json").read_text()))
            body = json.dumps(dict(model="qwen4", messages=[dict(role="user", content="3 + 4")], max_tokens=64)).encode()
            for task in json.loads((here / "tasks").read_text()):
                for _ in range(250):
                    rid = str(uuid.uuid4())
                    out.write(f"{task} {rid} {len(body)}\\n".encode() + body)
                    out.flush()
                    assert sys.stdin.buffer.readline() == b"json\\n"
                    while size := int(sys.stdin.buffer.readline()):
                        sys.stdin.buffer.read(size)
                    done.append([task.split("-")[2].upper(), hashlib.sha256(rid.encode()).hexdigest()[:16], [90, 30]])
            out.write(b"done " + json.dumps(done).encode() + b"\\n")
            """))
        reply = b'{"usage": {"prompt_tokens": 90, "completion_tokens": 30}}'
        self.http.side_effect = lambda *_a, **_k: mock.Mock(getresponse=mock.Mock(return_value=mock.Mock(
            status=200, getheader=mock.Mock(return_value="application/json"), read1=mock.Mock(side_effect=[reply, b""]))))
        with mock.patch.object(spike, "_radiance", return_value=None):
            ledger = spike.run_pi("relay-test", True, "local:ib-test", max_calls=250)
        self.assertEqual((ledger["matched"], len(ledger["requests"])), (True, 1000))

    def test_stream_cut_keeps_the_host_ledger_and_leaves_usage_unsettled(self):
        from tools import m2_d1_spike as spike
        task = runner._scenario_task_id("relay-test", "pi", "S1")
        body = json.dumps({"model": "qwen4", "messages": [{"role": "user", "content": "3 + 4"}],
                           "max_tokens": 64, "stream": True}).encode()
        (self.dir / "incus").write_text('#!/bin/sh\nd=$(dirname "$0")\n[ "$1" = query ] && exec cat "$d/vm.json"\n'
                                        'exec 3>&1\ncat "$d/frame"\nexec cat >/dev/null\n')
        (self.dir / "vm.json").write_text(json.dumps(self.VM))
        (self.dir / "frame").write_bytes(f"{task} 0f8fad5b-d9cb-469f-a165-70867728950e {len(body)}\n".encode() + body)
        part = b'data: {"choices":[{"index":0,"delta":{"content":"7"}}]}\n\n'
        self.http.side_effect = None
        self.http.return_value.getresponse.return_value = mock.Mock(
            status=200, getheader=mock.Mock(return_value="text/event-stream"),
            read1=mock.Mock(side_effect=[part, http.client.IncompleteRead(b"")]))
        counters = ('vllm:prompt_tokens_total{{model_name="qwen4",engine="0"}} {}\nvllm:generation_tokens_total'
                    '{{model_name="qwen4",engine="0"}} {}\nvllm:request_success_total{{model_name="qwen4",engine="0",'
                    'finished_reason="abort"}} {}\nradiance:client_disconnect_total{{model_name="qwen4",engine="0"}} {}'
                    '\n').format
        pages = {"/metrics": [counters(100, 50, 0, 0).encode(), counters(137, 78, 1, 1).encode()],
                 "/health": [b"{}", b"{}"], "/v1/models/qwen4": [b"{}"], "/props?model=qwen4": [b"{}"]}
        out = io.StringIO()
        with (mock.patch.object(spike, "_radiance", side_effect=lambda path, *_a, **_k: pages[path].pop(0)),
              mock.patch.object(spike.time, "sleep"), contextlib.redirect_stdout(out),
              self.assertRaisesRegex(SystemExit, "session aborted, usage not settled: IncompleteRead")):
            spike.main(["pi", "--run-id", "relay-test", "--vm", "local:ib-test"])
        ledger = json.loads(out.getvalue())
        self.http.assert_called_once()
        self.assertEqual((ledger["matched"], ledger["requests"], ledger["inflight"]["relayed_bytes"]),
                         (False, [], len(part)))
        self.assertEqual(ledger["usage_check"]["unaccounted"], {"prompt": 37, "generated": 28, "abort": 1})
        self.assertEqual((ledger["usage_check"]["disconnects"], ledger["usage_check"]["settled"]), (1, False))
        self.assertNotIn("sk-test-not-real", out.getvalue())


if __name__ == "__main__":
    unittest.main()
