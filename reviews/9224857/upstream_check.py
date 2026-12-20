"""Recheck the OpenCode 2.6.4 source facts behind the 9224857 review. Reads text only; runs nothing.

Fetch the tag (commit a448ad5c1c124f63b3395a2099a9f19269282247) into an empty directory, then:
  python3 -I reviews/9224857/upstream_check.py <dir>/opencode-2.6.4
Exit status 1 if any check fails.
"""
import re, sys
from pathlib import Path

P = Path(sys.argv[1]) / "packages"
CHECKS = [  # (file under packages/, regex, claim)
    ("core/src/config.ts", r'onExcessProperty: "ignore"', "unknown config keys are dropped silently"),
    *[("schema/src/config.ts", rf"^  {k}: ", f"top-level config key `{k}` exists") for k in
      ("update", "share", "automations", "permissions", "agents", "snapshots", "compaction", "plugins", "providers")],
    ("schema/src/config/compaction.ts", r"auto: Schema\.Boolean[\s\S]*background: Schema\.Boolean", "compaction.auto/background"),
    ("schema/src/config/agent.ts", r"disabled: Schema\.Boolean", "agents.<id>.disabled"),
    ("core/src/session/context.ts", r'Agent\.ID\.make\("title"\)', "title generation uses agent `title`"),
    ("schema/src/config/provider.ts", r"env: Schema\.String\.pipe\(Schema\.Array", "provider env list"),
    ("schema/src/config/provider.ts", r"context: Schema\.Int[\s\S]*output: Schema\.Int", "model limit.context/output"),
    ("schema/src/config/provider.ts", r"no control means none", "no capabilities.reasoning -> no reasoning variants"),
    ("schema/src/permission.ts", r"action: Schema\.String,\s*resource: Schema\.String,\s*effect: Effect", "rule shape"),
    ("core/src/permission/policy.ts", r"rules\.findLast\(", "last matching rule wins"),
    ("core/src/tool.ts", r"isActionDenied\(policy, tool\.options\?\.permission \?\? name\)\) continue", "denied tools hidden"),
    *[(f"core/src/tool/plugin/{t}.ts", r'permission: "edit"', f"{t} uses the edit permission") for t in ("edit", "write", "patch")],
    ("core/src/tool/model-policy.ts", r'usesPatch\(input\.model\) \? \["edit", "write"\] : \["patch"\]', "patch only for patch models"),
    ("core/src/tool/model-policy.ts", r'includes\("gpt-"\)', "patch models are gpt- ids"),
    *[(f"core/src/plugin/provider/{p}.ts", rf'"opencode\.provider\.{p}"', f"plugin opencode.provider.{p}") for p in ("ollama", "lmstudio", "vllm")],
    *[(f"core/src/tool/plugin/{f}.ts", rf'"opencode\.{i}"', f"plugin opencode.{i}") for f, i in
      (("opencode", "tools"), ("webfetch", "tool.webfetch"), ("websearch", "tool.websearch"), ("subagent", "tool.subagent"))],
    *[("cli/src/server-process.ts", rf"process\.env\.{v}\b", f"{v} is read") for v in
      ("OPENCODE_DISABLE_MODELS_FETCH", "OPENCODE_DISABLE_PROJECT_CONFIG", "OPENCODE_DISABLE_CLAUDE_CODE",
       "OPENCODE_CONFIG", "OPENCODE_DISABLE_FILEWATCHER", "OPENCODE_DISABLE_FFF")],
    ("cli/src/services/updater.ts", r"process\.env\.OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_AUTOUPDATE is read"),
    ("core/src/model.ts", r"process\.env\.OPENCODE_DISABLE_FREE_MODELS", "OPENCODE_DISABLE_FREE_MODELS is read"),
    ("server/src/routes.ts", r"InstructionDiscovery\.configured\(\{\s*project: options\.config\?\.project", "project flag also gates AGENTS.md"),
    ("cli/src/services/standalone.ts", r'"--stdio", "--port", "0"', "standalone server on an ephemeral port"),
    ("cli/src/services/standalone.ts", r"randomBytes\(32\)", "standalone server password"),
    ("core/src/config/variable.ts", r"\\\{env:\(\[\^\}\]\+\)\\\}", "{env:VAR} substitution"),
    *[("core/src/formatter/builtins.ts", rf'findExecutable\("{b}"\)', f"formatter {b} needs its binary") for b in ("ruff", "uv")],
]
failed = 0
for rel, rx, claim in CHECKS:
    text = (P / rel).read_text(encoding="utf-8")
    m = re.search(rx, text, re.M)
    line = text.count("\n", 0, m.start()) + 1 if m else None
    failed += m is None
    print(f"{'PASS' if m else 'FAIL'} {rel}:{line or '-'}  {claim}")
# The registry's generic switches are not read anywhere in the shipped sources.
sources = [f for f in P.rglob("*") if f.suffix in (".ts", ".rs", ".js") and f.is_file()
           and "node_modules" not in f.parts and not re.search(r"(/test|\.test\.|parity)", str(f))]
for var in ("OPENCODE_TELEMETRY_DISABLED", "OPENCODE_AUTO_UPDATE_DISABLED", "DO_NOT_TRACK"):
    hits = [f for f in sources if var in f.read_text(encoding="utf-8", errors="replace")]
    failed += bool(hits)
    print(f"{'PASS' if not hits else 'FAIL'} {var} read in {len(hits)} source files (expected 0)")
sys.exit(1 if failed else 0)
