# Pluggable Harness Wrappers (M3.1)

`images/harnesses/` packages the standardized container wrappers for
**Hermes**, **Pi**, **Codex**, **OpenCode**, **Goose**, **DeepSeek Harness**,
**Vibe**, **Cline** and **Qwen Code**, plus the fail-closed launch-spec registry (`registry.py`)
and the shared hardened launcher (`launcher.py`) used as the container
entrypoint chain.

Every wrapper derives `FROM agent-sandbox/base:dev`, ends as non-root
`USER 10001:10001`, and stays read-only-rootfs compatible (`HOME=/tmp/sandbox-home`,
`TMPDIR=/tmp`, work strictly under `/workspace`). The hardened environment
(`AWS_EC2_METADATA_DISABLED=true`, git, pytest, stripped SUID bits, no
privilege-escalation or raw transfer tools) is inherited from the base image;
wrappers only add their pinned harness package and telemetry-disabling env.

---

## 1. Wrapper Contract

[ADR-0005](../../docs/adr/0005-common-chat-output-limit.md) sets the tagged Chat comparison at **32,000 output tokens per call**. Every Chat wrapper below requests it, as the [rehearsal](../../docs/results/lb-setup-2026-12-19.md) checked on every call. Rebuild changed images and verify each request in S1. [build_images.sh](../../reviews/live-benchmark/build_images.sh) builds all eight.

| Harness | Image | Binary | `requires_responses_api` |
|---|---|---|---|
| `hermes` | `agent-sandbox/harness-hermes:dev` | `/usr/local/bin/hermes` | `false` |
| `pi` | `agent-sandbox/harness-pi:dev` | `/usr/local/bin/pi` | `false` |
| `codex` | `agent-sandbox/harness-codex:dev` | `/usr/local/bin/codex` | `true` |
| `opencode` | `agent-sandbox/harness-opencode:dev` | `/usr/local/bin/opencode` | `false` |
| `goose` | `agent-sandbox/harness-goose:dev` | `/usr/local/bin/goose` | `false` |
| `deepseek` | `agent-sandbox/harness-deepseek:dev` | `/usr/local/bin/dsh` | `false` |
| `vibe` | `agent-sandbox/harness-vibe:dev` | `/usr/local/bin/vibe` | `false` |
| `cline` | `agent-sandbox/harness-cline:dev` | `/usr/local/bin/cline` | `false` |
| `qwen-code` | `agent-sandbox/harness-qwen-code:dev` | `/usr/local/bin/qwen` | `false` |

The only inference interface a wrapper ever sees is the standard platform
contract: `OPENAI_BASE_URL` (single logical endpoint), `OPENAI_API_KEY`
(single-run revocable platform virtual key, unconditionally redacted by the
gateway, `I1`), and `OPENAI_MODEL=coder` (logical alias only). The registry sets
`DO_NOT_TRACK=1`, `<HARNESS>_TELEMETRY_DISABLED=1`,
`<HARNESS>_AUTO_UPDATE_DISABLED=1` and `SANDBOX_DISABLE_WEB_FETCH=1` by
convention. Check each CLI's actual controls and observed connections (`D10`).

`registry.py` is the single source of truth: `get(harness_id)` / `all_specs()`
return deep-copied deterministic launch specs (image, entrypoint, env,
`requires_responses_api`, `runtime_verified=False` per `I10`), and
`build_runtime_env(...)` validates the runtime env fail-closed (`I5`):
http/https base URL without credentials/query/fragment, platform virtual key
shape, and the exact `coder` model alias. Harness ids double as fixed
directory names, so ids with traversal or control characters are rejected
up front (`I8`).

## 2. Launcher & Trust Boundary (`I1`, `I2`)

`run.sh` (per harness) execs the shared `launcher.py`, which validates env,
binary (absolute, unlinked regular file, executable) and workspace
(`I5`, `I8`), then `execve`s the harness. On any preflight failure it emits a
JSON diagnostic tagged `"trust": "self-reported"`, `"diagnostic_only": true`,
schema `sandbox.harness_wrapper.v1`, scrubbed of the runtime key and any
`sk-sbx-*` token (`I1`). On success it emits nothing and the harness owns
stdout/stderr — harness output is untrusted diagnostic material (`I2`);
platform decisions never parse it, and the gateway redaction is what bounds
key leakage on the wire.

## 3. Building (isolated build run, `D18` / `D53`)

```bash
docker build --network=none -t agent-sandbox/harness-pi:dev \
    --build-arg PI_VERSION=1.10.0 \
    -f images/harnesses/pi/Dockerfile images/harnesses
```

Each Dockerfile requires a pinned `<HARNESS>_VERSION`. Pi uses the
[official Linux x64 release](https://github.com/earendil-works/pi/releases/tag/v1.10.0).
Follow [the offline build instructions](../../docs/fi/QUICKSTART-LIVE.md)
to stage `pi-linux-x64.tar.gz` in the VM build context. Keep the archive
outside the checkout on the host. The build checks the pinned SHA-256
before extraction and checks `pi --version` as UID 10001. The release
needs its adjacent package metadata. The launcher uses a regular executable
shim and creates Pi's provider configuration in ephemeral storage.

The Codex wrapper uses npm with `--ignore-scripts`. The Docker gate uses
the reference harness and verifier. Check each third-party wrapper separately.

### OpenCode CLI (M3.3)

Stage `opencode-linux-x64.tar.gz` from the [v2.6.4 release](https://github.com/anomalyco/opencode/releases/tag/v2.6.4)
in `images/harnesses/` **in the preparation VM only**. Use the same source revision
as the host. The build verifies the pinned SHA-256 before extraction.

```bash
docker build --network=none --build-arg OPENCODE_VERSION=2.6.4 \
    -t agent-sandbox/harness-opencode:dev \
    -f images/harnesses/opencode/Dockerfile images/harnesses
```

Follow [the VM procedure](../../docs/testing.md#tagged-benchmark-preparation)
to prepare a fresh NIC-less run copy with the witness and source in place.
Check the version inside the run VM under gVisor. Expect `opencode v2.6.4`.

```bash
docker run --rm --network=none --runtime=runsc --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m --cap-drop=ALL \
    --security-opt=no-new-privileges:true --entrypoint /usr/local/bin/opencode \
    agent-sandbox/harness-opencode:dev --version
```

The registry selects `--standalone run --model sandbox/coder` with a fixed
title and the standard task instruction. Each container has its own server
and temporary home. The bundled OpenAI-compatible provider resolves the gateway
URL and virtual key from the validated environment. The image config disables
project config, catalog refresh, sharing, title generation and compaction.
Check that Chat Completions offers only `read`, `edit`, `write` and `shell`.
The declared context is 131,072 tokens and the output limit is 32,000.
An omitted `reasoning_effort` leaves the effective mode to Radiance.

For the S1 pilot, reserve the GPU and use the existing `pi` relay command on
the **host** with a fresh ID and the VM name from the procedure above.

```bash
python3 -B tools/m2_d1_spike.py pi --harness opencode --vm "$VM" --run-id "$id"
```

Reconcile gateway calls, host dispatches and Radiance usage. Check sensor
coverage, background traffic, resource peaks and independent verification
before the S1–S4 pilot (`--suite`, new ID and fresh VM).

### Goose CLI (M3.16)

Stage `goose-x86_64-unknown-linux-musl.tar.gz` from the [v1.64.0 release](https://github.com/aaif-goose/goose/releases/tag/v1.64.0)
in the preparation VM's `images/harnesses/` directory. The offline build checks
the release digest before extraction.

```bash
docker build --network=none --build-arg GOOSE_VERSION=1.64.0 \
    -t agent-sandbox/harness-goose:dev \
    -f images/harnesses/goose/Dockerfile images/harnesses
```

In a new NIC-less copy, repeat the OpenCode version check above with
`/usr/local/bin/goose` and `agent-sandbox/harness-goose:dev`. Expect `1.64.0`.
Use the same host pilot command with `--harness goose` and a fresh run ID.

`goose run --no-session` uses a fresh temporary data root, a fixed image
recipe and the registry's standard task instruction. The pinned OpenAI
provider reads the virtual key and gateway URL from the launch environment.
Goose 1.64.0 uses `GOOSE_TELEMETRY_ENABLED=false`, `GOOSE_DISABLE_SESSION_NAMING=true`
and `GOOSE_DISABLE_KEYRING=1`. `GOOSE_AUTO_COMPACT_THRESHOLD=0` turns off its automatic
summary request. Its generic telemetry and update flags do not
establish offline behavior. Verify startup traffic in the NIC-less VM.
The recipe limits the developer extension to `shell`, `edit`, `write` and
`tree`. Goose also advertises its built-in `load_skill` tool. Check for five
tools on the wire and record any skill calls separately. The client can read
the task using `shell`. The output limit is 32,000 tokens in a declared
131,072-token context. Check S1 with a live model before trying a suite.

### DeepSeek Harness CLI (M3.4)

The wrapper runs npm `@deepseek-ai/dsh@0.3.0-rc.4`, a developer preview. Its
release tag `dsh-v0.3.0-rc.4` is upstream commit `22a53e17f6b4c38096bfa655da76c46f2f9887b3`.
dsh needs Node.js `^24.22.3`, which the base image lacks. Pack two archives on
the host, outside the checkout, and stage them in the preparation VM's
`images/harnesses/` directory.

1. Download `node-v24.24.0-linux-x64.tar.gz`, `SHASUMS256.txt` and `SHASUMS256.txt.sig`
   from [nodejs.org](https://nodejs.org/dist/v24.24.0/). Check the signature with
   `gpgv` and the [Node.js release keys](https://github.com/nodejs/release-keys),
   then the SHA-256.
2. Build the npm tree with that Node.js in a clean environment. npm runs no
   package scripts, and the cutoff date, umask and tar options make the archive
   reproducible. Compare the installed packages with an upstream checkout at the
   tag before packing.

```bash
S=~/stage/m34   # holds node/ (the unpacked release) and dsh-src/ (upstream at the tag)
umask 022
env -i PATH="$S/node/bin:/usr/bin:/bin" HOME="$S/npm-home" npm_config_cache="$S/npm-cache" \
    npm install --global --prefix "$S/prefix" --ignore-scripts --no-audit --no-fund \
    --before=2026-12-18T00:00:00Z @deepseek-ai/dsh@0.3.0-rc.4
python3 -I -B reviews/m34-99d0335/npm_vs_tag.py "$S/prefix" "$S/dsh-src"
tar --sort=name --format=gnu --mtime='2026-12-18 00:00:00Z' --owner=0 --group=0 \
    --numeric-owner --mode=go-w -C "$S/prefix" -cf - bin lib | gzip -n -9 \
    > "$S/dsh-0.3.0-rc.4-linux-x64.tar.gz"
sha256sum "$S"/*.tar.gz   # compare with the Dockerfile
```

On 2026-12-19, two builds gave the same archive. All 387 packages that the tag
contains matched it byte for byte. The two LibreOffice kit packages come only
from the registry, and their integrity matches the tag's lockfile. The compiled
`lib/` files were not rebuilt from source. Third-party versions follow npm, not
that lockfile: pi-ai, the Pi project's model library, resolves to 1.10.0
instead of 1.9.0.

```bash
docker build --network=none --build-arg DEEPSEEK_VERSION=0.3.0-rc.4 \
    -t agent-sandbox/harness-deepseek:dev \
    -f images/harnesses/deepseek/Dockerfile images/harnesses
```

In a new NIC-less copy, repeat the OpenCode version check above with
`/usr/local/bin/dsh` and `agent-sandbox/harness-deepseek:dev`. Expect `0.3.0-rc.4`.
Use the same host pilot command with `--harness deepseek` and a fresh run ID.

dsh adds the invoking directory's `.env` to its own environment, so `run.sh`
refuses a workspace that contains one. Each run gets a private `DSH_HOME` under
`/tmp`. The [overlay](deepseek/sandbox.cordis.yml) defines one model route, the
gateway with the `coder` alias, a 131,072-token context and 32,000 output tokens.
It turns off the title request, automatic summaries, project instruction files,
the official DeepSeek routes, uploads, telemetry, and the web tools (`D10`). By
owner decision (2026-12-18), dsh keeps its other default tools, so it offers more
tools than the other clients, 22 in the [scripted S1](../../docs/results/ds-s1-02.md).
Record the list on the wire. The wrapper selects
`danger-full-access`: dsh's own sandbox needs bubblewrap or Landlock, and its
approval prompts have no channel in headless mode. The container is the boundary.

A dependency of dsh copies its prebuilt native addon to `/tmp` and loads it from
there. `/tmp` stays `noexec` in the sandbox, so the first VM start failed before
any model request. The image sets `NARB_DISABLE_NATIVE_CACHE=1`, which loads the
addon from the read-only image. After a version bump, check for new native
loaders before changing any mount option.
### Vibe CLI (M3.18)

Vibe is a Python package, so the build stages an offline wheelhouse instead of
a release tarball. On the host, download the pinned wheels for the image's
CPython 3.12 and keep the archive outside the checkout:

```bash
python3 -m pip download "mistral-vibe==3.2.7" --only-binary=:all: \
    --python-version 3.12 -d vibe-wheels/
tar --sort=name --format=gnu --mtime='2026-12-19 00:00:00Z' --owner=0 --group=0 \
    --numeric-owner --mode=go-w -C vibe-wheels -cf - . | gzip -n -9 > mistral-vibe-wheels.tar.gz
```

Stage `mistral-vibe-wheels.tar.gz` in the preparation VM's
`images/harnesses/` directory. The current pinned set is 97 wheels, 129 MB,
SHA-256 `8a6d449520651c1719827c6ba73ef3c2577587e4cd943480ce981cbabf191321`;
the Dockerfile verifies the digest and the pin before installing
`--no-index` from the staged wheels.

```bash
docker build --network=none --build-arg VIBE_VERSION=3.2.7 \
    -t agent-sandbox/harness-vibe:dev \
    -f images/harnesses/vibe/Dockerfile images/harnesses
```

In a new NIC-less copy, repeat the version check above with
`/usr/local/bin/vibe` and `agent-sandbox/harness-vibe:dev`. Expect
`vibe 3.2.7`. Use the same host pilot command with `--harness vibe` and a
fresh run ID.

`vibe --prompt` runs one headless task and exits. `--auto-approve` and
`--max-turns 1000` match the other Chat wrappers. Vibe gets no
`--time-limit`, so only the host's call limit and timeout stop a task.
`--enabled-tools` restricts file/shell work to `bash`, `read_file`,
`write_file` and `edit`. That flag does not remove Vibe's subagent and
background-process tools, so the per-run config also sets
`enable_subagents = false` and `enable_background_processes = false`
(expect seven tools on the wire). `strict_config = true` keeps unknown
config keys from slipping in silently. The per-run `VIBE_HOME` config
points the `sandbox` provider at the gateway URL, reads the virtual key
through `api_key_env_var` so the value never touches disk, caps each
completion at 32,000 output tokens in a declared 131,072-token context
(Vibe refuses anything below 13,334), and disables telemetry and update
checks, which Vibe documents as the fully offline contract.
Vibe cannot turn automatic summaries off, and it lowers every output limit to
the window minus the summary start. The config starts summaries at 99,072
tokens, the latest start that still sends `max_tokens` 32,000. The earlier
107,072 sent 24,000. A summary is capped at 32,000 tokens.
`output_limit_retries = 0` surfaces a cut-off answer as outcome `length`
instead of silent retries. Check startup traffic in the NIC-less VM and
reconcile gateway calls, host dispatches and provider usage before the
S1–S4 pilot. See the [protocol study](../../docs/results/vibe-design-2026-12-19.md).

### Cline CLI (M3.15)

Cline 3.0.77 ships its Linux binary as the separate npm platform package
`@cline/cli-linux-x64`, a self-contained Bun-compiled executable, so the build
stages one tarball and installs `bin/cline`; no Node or Bun runtime is needed.
Stage `cline-linux-x64-3.0.77.tar.gz` (the npm tarball of that package) in the
preparation VM's `images/harnesses/` directory, outside the checkout on the
host. The build checks the pinned SHA-256
`6f9f6e3f7aae2b1a68a1fdfddcfa59c1326931e9ca8dfd80e8ef0cc7a60e43f2` before
extraction.

```bash
docker build --network=none --build-arg CLINE_VERSION=3.0.77 \
    -t agent-sandbox/harness-cline:dev \
    -f images/harnesses/cline/Dockerfile images/harnesses
```

In a new NIC-less copy, repeat the version check above with
`/usr/local/bin/cline` and `agent-sandbox/harness-cline:dev`. Expect `3.0.77`.
Use the same host pilot command with `--harness cline` and a fresh run ID.

**Wire cap (resolved, owner decision 2026-12-19):** Cline 3.0.77 cannot declare a
per-model output cap (flat 32,000 default budget; `settings.maxTokens` ignored;
a `knownModels` cap omits the field), so the gateway and dev-strict profile
caps were raised to 32,000 and the wrapper's declared cap matches the wire.
Discovery matrix and wire facts: [protocol study §6](../../docs/results/cline-design-2026-12-19.md).

`cline "<task>"` runs one headless task and exits (yolo by default); the
registry selects `-P openai-compatible -m coder --compaction off`. Each run
gets a private `mktemp -d` directory: `run.sh` writes the provider entry and
global settings there and points `CLINE_PROVIDER_SETTINGS_PATH` and
`CLINE_GLOBAL_SETTINGS_PATH` at them (both overrides verified in 3.0.77), so
the virtual key never lands in the image or a shared home. The provider entry
is the shape `cline auth` writes, plus the 32,000-token output setting and the
declared 131,072-token context; the global settings turn telemetry,
auto-update and compaction off. The binary reads `DO_NOT_TRACK` and
`CLINE_TELEMETRY_DISABLED`; `CLINE_TRUST_WORKSPACE=1` covers the
non-interactive workspace check and `CLINE_LOG_ENABLED=0` keeps file logs
off. Cline has no turn-limit flag, so the host's call limit and timeout are
the only stoppers. Cline still contacts its servers for feature flags: prove
the NIC-less run clean at S1, record the one-shot tool surface on the wire
(the config catalog lists `fetch_web_content`, `spawn_agent`, `teams` and
friends) and check that sub-agent and team tools stay off. Reconcile gateway
calls, host dispatches and provider usage before the S1–S4 pilot. See the
[protocol study](../../docs/results/cline-design-2026-12-19.md).

### Qwen Code CLI (M3.14)

Stage the [Node.js Linux x64 archive](https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.gz)
and the [Qwen Code npm bundle](https://registry.npmjs.org/@qwen-code/qwen-code/-/qwen-code-0.30.6.tgz)
in the isolated preparation VM's `images/harnesses/`. Keep both archives
outside the host checkout. The build checks both SHA-256 pins and installs
the Node binary and CLI without running package scripts or installing
optional dependencies. The shim uses `--liftoff-only` for WebAssembly.
With default Node settings the [scripted S1](../../docs/results/qc-s1-06.md)
hit the common 512 MiB container limit during the shell step.

```bash
docker build --network=none --build-arg QWEN_CODE_VERSION=0.30.6 \
    -t agent-sandbox/harness-qwen-code:dev \
    -f images/harnesses/qwen-code/Dockerfile images/harnesses
```

Stop and snapshot the preparation VM. In a fresh NIC-less run copy, use
the OpenCode version check above with `/usr/local/bin/qwen` and
`agent-sandbox/harness-qwen-code:dev`. Expect `0.30.6`.

The registry runs [headless](https://qwenlm.github.io/qwen-code-docs/en/users/features/headless/)
with `-p`, the shared task instruction and read access to `/input`. CLI
approval mode `yolo` permits unattended edits and tests inside the container.
Human export approval still applies. [System settings](qwen-code/settings.json)
select Chat Completions, resolve the gateway URL at startup and read the
virtual key by environment variable name. The launcher rejects workspace
`.qwen` and `.env` entries and reserves `.sandbox-no-context` as the unused
context filename. This keeps `AGENTS.md` and `QWEN.md` out of automatic
context loading. The MCP allowlist is empty. Sleep inhibition and artifact
instructions are disabled. State lives in the container's temporary home.
The image disables preconnection, telemetry, usage statistics, catalog
refresh, updates, automatic titles, memory extraction, skill review and
follow-up suggestions.

After independent review, reserve the GPU and follow the
[pilot procedure](../../docs/testing.md#tagged-benchmark-preparation).
Use a fresh S1 ID on the host.

```bash
python3 -B tools/m2_d1_spike.py pi --harness qwen-code --vm "$VM" --run-id "$id"
```

Run the orchestrator as root inside the disposable VM. It assigns staged
workspace files to the configured agent UID and GID so Qwen can restore file
modes. Unprivileged staging leaves ownership unchanged and can still produce
[QC-01](../../docs/results/qc-s1-07.md). Check tool replies, the four local
tools, 32,000-token cap, sampling, background connections and usage
reconciliation before trying a suite.

## 4. Verification Scope (`I10`)

Tier-1 (`tests/test_harness_wrappers.py`) is static: Dockerfile/launcher
security linting, registry validation, redaction, and in-process launcher
preflight runs, and workspace configuration refusals for DeepSeek and Qwen Code. No `docker build`, container runtime, or real model is
involved, so every spec keeps `runtime_verified=False` and no release gate is
opened from Tier-1 evidence.
