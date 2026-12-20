"""Unmocked host smoke for 9224857: registry -> runner plan -> Dockerfile ENV -> real launcher subprocess.

Never runs OpenCode: third-party harnesses run only in NIC-less run VMs. A stand-in binary echoes the
argv and env the launcher hands over. Key-like test values are assembled at runtime.
Usage: python3 -B reviews/9224857/oc_launch_smoke.py
"""
import json, os, re, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from benchmark import runner  # noqa: E402
from images.harnesses import registry  # noqa: E402

plan = runner.resolve_harness("opencode", "S1")
key = "sk-" + "sbx-" + "smokeonly0123456789abcdefXYZ"
env = registry.build_runtime_env("opencode", base_url="http://10.89.7.1:8080/v1/", api_key=key)
block = re.search(r"^ENV (.*?)\n\n", (ROOT / "images/harnesses/opencode/Dockerfile").read_text(), re.S | re.M)
image_env = dict(kv.split("=", 1) for kv in re.findall(r"([A-Z_]+=\S+)", block.group(1)))
with tempfile.TemporaryDirectory() as tmp:
    os.mkdir(f"{tmp}/workspace")
    stub = f"{tmp}/opencode"
    Path(stub).write_text('#!/bin/sh\nprintf "ARG %s\\n" "$@"\nenv | grep -E "^(OPENCODE_|OPENAI_|DO_NOT)" | sort\n')
    os.chmod(stub, 0o555)
    full = {"PATH": "/usr/bin:/bin", "HOME": f"{tmp}/home", **image_env, **env}
    argv = [sys.executable, "-B", str(ROOT / "images/harnesses/launcher.py"), "--harness", "opencode",
            "--binary", stub, "--workspace", f"{tmp}/workspace", "--", *plan.command[1:]]
    out = subprocess.run(argv, env=full, capture_output=True, text=True, timeout=30)
    print("launcher rc:", out.returncode)
    print(out.stdout.replace(key, "[KEY]"), end="")
    bad_key = "sk-" + "proj-" + "x" * 32  # a non-platform key must fail closed before exec
    bad = subprocess.run(argv, env={**full, "OPENAI_API_KEY": bad_key}, capture_output=True, text=True, timeout=30)
    print("non-sbx key rc:", bad.returncode, json.loads(bad.stdout)["error_type"],
          "value echoed:", bad_key in bad.stdout + bad.stderr)
    # OpenCode 2.6.4 {env:VAR} substitution (packages/core/src/config/variable.ts:28) on the real config.
    text = (ROOT / "images/harnesses/opencode/opencode.json").read_text()
    cfg = json.loads(re.sub(r"\{env:([^}]+)\}", lambda m: env.get(m.group(1), ""), text))
    print("provider baseURL:", cfg["providers"]["sandbox"]["settings"]["baseURL"])
    print("plan:", plan.command[0], "| responses_api:", plan.requires_responses_api,
          "| mode:", plan.mode, "| static env:", sorted(dict(plan.static_env)))
