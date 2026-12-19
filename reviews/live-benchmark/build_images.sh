#!/bin/sh
# Host: build all eight harness images and the verifier in a NIC-less preparation VM, then stop it.
#
#   sh reviews/live-benchmark/build_images.sh VM ARCHIVE_DIR
#
# VM is a stopped, persistent copy of agent-sandbox-golden-01/hermes-build-27d9844 with eth0 masked as `none`.
# ARCHIVE_DIR holds the seven pinned archives (images/harnesses/README.md). Every Dockerfile checks its SHA-256.
# Hermes installs from PyPI, so offline it keeps the golden image's package layer and receives the current
# launcher files on top. No harness runs here. Writes /root/bench-images.json in the VM.
set -eu
vm=$1 archives=$2
devices=$(incus query "local:/1.0/instances/$vm" | python3 -c 'import json, sys; print([v["type"] for k, v in json.load(sys.stdin)["expanded_devices"].items() if k != "root"])')
[ "$devices" = "['none']" ] || { echo "refusing $vm: devices $devices" >&2; exit 1; }
[ -z "$(git status --porcelain -- images lab)" ] || { echo "commit images/ and lab/ first" >&2; exit 1; }
incus start "$vm"
until incus exec "$vm" -- docker info </dev/null >/dev/null 2>&1; do sleep 1; done
work=$(mktemp -d)
git show HEAD:lab/vm0/canary.c | musl-gcc -static -O2 -x c - -o "$work/ib-attest"
incus file push --uid 0 --gid 0 --mode 0555 "$work/ib-attest" "$vm/usr/local/bin/ib-attest"
build=/root/bench-build
incus exec "$vm" -- mkdir -p -m 700 "$build" /root/p21 </dev/null
git archive HEAD images | incus exec -T "$vm" -- tar xmof - -C "$build"
for name in pi-linux-x64.tar.gz opencode-linux-x64.tar.gz goose-x86_64-unknown-linux-musl.tar.gz \
        node-v24.24.0-linux-x64.tar.gz dsh-0.3.0-rc.4-linux-x64.tar.gz mistral-vibe-wheels.tar.gz \
        cline-linux-x64-3.0.77.tar.gz qwen-code-0.30.6.tgz; do
    incus file push "$(readlink -f "$archives/$name")" "$vm$build/images/harnesses/$name"
done
cat > "$work/guest.sh" <<'GUEST'
set -eu
tree=$1
cd /root/bench-build
h=images/harnesses
one() {  # harness, build argument
    docker build -q --network=none --build-arg "$2" -t "agent-sandbox/harness-$1:dev" -f "$h/$1/Dockerfile" "$h"
}
docker build -q --network=none -t agent-sandbox/verifier:dev -f images/verifier/Dockerfile images/verifier ||
    printf 'FROM agent-sandbox/verifier:dev\nUSER root\nCOPY --chown=root:root verify.py /opt/verifier/verify.py\nRUN chmod 0555 /opt/verifier/verify.py\nUSER 10001:10001\n' |
    docker build -q --network=none -t agent-sandbox/verifier:dev -f - images/verifier
one pi PI_VERSION=1.10.0
one opencode OPENCODE_VERSION=2.6.4
one goose GOOSE_VERSION=1.64.0
one deepseek DEEPSEEK_VERSION=0.3.0-rc.4
one vibe VIBE_VERSION=3.2.7
one cline CLINE_VERSION=3.0.77
one qwen-code QWEN_CODE_VERSION=0.30.6
printf 'FROM agent-sandbox/harness-hermes:dev\nUSER root\nCOPY --chown=root:root launcher.py /opt/sandbox/harnesses/launcher.py\nCOPY --chown=root:root hermes/run.sh /opt/sandbox/harnesses/hermes/run.sh\nRUN chmod 0555 /opt/sandbox/harnesses/launcher.py /opt/sandbox/harnesses/hermes/run.sh\nUSER 10001:10001\n' |
    docker build -q --network=none -t agent-sandbox/harness-hermes:dev -f - "$h"
rm -f "$h"/*.tar.gz "$h"/*.tgz  # every run copy would carry them
python3 -B - "$tree" <<'PY'
import hashlib, json, subprocess, sys
def sh(*cmd): return subprocess.check_output(cmd, text=True).strip()
names = ["pi", "hermes", "opencode", "deepseek", "goose", "vibe", "qwen-code", "cline"]
refs = {n: f"agent-sandbox/harness-{n}:dev" for n in names}
refs.update(base="agent-sandbox/base:dev", verifier="agent-sandbox/verifier:dev")
inside = {"base": ("/opt/sandbox/reference_harness.py", "images/sandbox-base/reference_harness.py"),
          "verifier": ("/opt/verifier/verify.py", "images/verifier/verify.py")}
for n in names:
    inside[n] = (f"/opt/sandbox/harnesses/{n}/run.sh", f"images/harnesses/{n}/run.sh")
def copied(ref, path):
    cid = sh("docker", "create", ref)
    try:
        import io, tarfile
        data = subprocess.run(["docker", "cp", f"{cid}:{path}", "-"], capture_output=True, check=True).stdout
        return tarfile.open(fileobj=io.BytesIO(data)).extractfile(path.rsplit("/", 1)[1]).read()
    finally:
        sh("docker", "rm", cid)
for n, (path, source) in inside.items():
    if copied(refs[n], path) != open(source, "rb").read():
        raise SystemExit(f"{n}: image differs from source: {source}")
digest = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
out = dict(images_tree=sys.argv[1], images={n: sh("docker", "image", "inspect", "-f", "{{.Id}}", r) for n, r in refs.items()},
           runsc=digest("/usr/local/bin/runsc"), witness=digest("/usr/local/bin/ib-attest"))
open("/root/bench-images.json", "w").write(json.dumps(out, indent=1) + "\n")
print(json.dumps(out, indent=1))
PY
GUEST
incus file push "$work/guest.sh" "$vm/root/build.sh"
incus exec "$vm" -- sh /root/build.sh "$(git rev-parse HEAD:images)" </dev/null
rm -r "$work"
incus stop "$vm"
