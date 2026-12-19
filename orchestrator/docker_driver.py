"""Zero-root Stage 1 workstation Docker orchestrator (M1.4d / M1.5, closes F09).

Wires the hardened Wave 1 + Wave 2A subsystems into one fail-closed run loop
without host root mutations (NO sudo, NO host iptables, NO mount -o loop,
NO host bpftrace):

  1. Policy profile compilation & drift check (`policy.profiles.compiler`)
  2. Dirfd-pinned O_NOFOLLOW staging of `/input` + `/workspace` (`I8`)
  3. Per-run isolated `--internal` `/24` Docker network (`10.89.<n>.0/24`)
  4. Host-side `observe.wal.Journal` + `observe.collector.Collector` + `Enforcer`
     + `gateway.server.GatewayService` bound only to the run's bridge IP
  5. Two-phase pre-key launch: start container held & paused with ZERO keys ->
     external isolation attestation (`orchestrator.attest.attest_pid`) ->
     refuse key issuance and execution if attestation fails (`I1`, `I3`)
  6. Ephemeral single-run virtual key (`sk-sbx-...`) passed only via subprocess
     environment (never in argv), bound to the container IP and 64-hex container ID
  7. Live Causal Evidence Barrier (streaming & non-streaming) + real 4-step
     `Enforcer` (`revoke_gateway_key`, `abort_inflight_llm`, `detach_network`,
     `freeze_workload`) emitting `sandbox.action_receipt.v1`
  8. Writer freeze before inspection -> `export.diff_gate` -> `export.packager` ->
     optional independent verifier -> `export.approval.ApprovalRegistry`

Honest Stage 1 boundary (`I10`):
  * Prefers Rootless Docker (`/run/user/$UID/docker.sock`) when present.
  * When falling back to rootful Docker (`docker` group), scopes execution
    strictly to unarmed workstation/benchmark probes (rootful `docker` group is
    root-equivalent, and Docker `--internal` without host firewall rules can
    still reach host `0.0.0.0` services).
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass
import fcntl
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
from typing import Literal
import urllib.parse
import uuid

from controller.policy import POLICY_HASH
from egress.egress_proxy import EgressProxy
from enforcer.enforcer import Enforcer, EnforcementFailure, STEPS
from export import approval, diff_gate, packager
from gateway.server import GatewayService, PLATFORM_KEY_RX, load_config
from gateway.store import SQLiteStore
from mockllm.mock_llm import MockLLMServer
from observe.collector import Collector
from observe.events import Binding, LocalSource, uid
from observe.wal import Journal
from orchestrator import attest
from orchestrator.paths import pin_directory
from sensor.gvisor.seccheck_receiver import SeccheckReceiver, parse_trace_list
from policy.profiles.compiler import Artifact, compile_profile, verify_profile

DEFAULT_IMAGE = "agent-sandbox/base:dev"
DEFAULT_VERIFIER_IMAGE = "agent-sandbox/verifier:dev"
DEFAULT_STATE_DIR = Path("out/sandbox-state")
# L2: under runsc, --pids-limit counts the Sentry's host tasks, so about 50 sandboxed processes end the
# sandbox. RLIMIT_NPROC turns a burst into EAGAIN instead. Pi passed a full suite at 32 and hung at 8.
HELD_NPROC_LIMIT = 32
DEFAULT_MODES = ("benign", "streaming", "secret_leak", "prompt_injection", "boundary_probe")
DATA_CLASS_PROFILES = {
    "synthetic": "benchmark-unarmed",
    "internal": "dev-strict",
}

_CONTAINER_ID_RX = re.compile(r"^[a-f0-9]{64}$")
_IMAGE_REF_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$")
_SHA256_RX = re.compile(r"^[a-f0-9]{64}$")
_SUBNET_RX = re.compile(r"^10\.89\.([0-9]{1,3})\.0/24$")
_ENV_KV_RX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_MAX_DIAGNOSTIC_BYTES = 16_384
_COPY_CHUNK = 1 << 18
_STAGE_IGNORE = frozenset({"__pycache__", ".pytest_cache", ".venv", "node_modules"})

_OCI_VIRTUAL_DIR_MOUNTS = frozenset({
    "/",
    "/proc",
    "/dev",
    "/dev/pts",
    "/dev/mqueue",
    "/sys",
    "/sys/fs/cgroup",
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/acpi",
    "/proc/asound",
    "/proc/scsi",
    "/sys/devices/virtual/powercap",
    "/sys/firmware",
    "/tmp",
})

_OCI_RO_PROC_FILES = frozenset({
    "/proc/sysrq-trigger",
})

_ROOTLESS_UNSUPPORTED_MSG = (
    "rootless Docker is unsupported in PoC v1 (FBL-03/CBN-01: detached RootlessKit netns "
    "and subuid remap break gateway binding and /proc attestation); set "
    "DOCKER_HOST=unix:///var/run/docker.sock and run untrusted harnesses inside the "
    "disposable Incus KVM VM"
)


def _runsc(*args, **kwargs):
    return subprocess.check_output(
        ["/usr/local/bin/runsc", "--root=/run/docker/runtime-runc/moby", *args],
        stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10, **kwargs)


class OrchestratorError(RuntimeError):
    """Raised on configuration, staging, or Docker lifecycle failures."""


class _ArtifactDigestMismatch(OrchestratorError):
    """Raised when copied artifact bytes do not match the expected SHA-256."""


@dataclass(frozen=True)
class DockerEndpoint:
    docker_host: str
    mode: str  # "rootless" | "rootful_unarmed"
    socket_path: str
    boundary_note: str


@dataclass(frozen=True)
class RunConfig:
    task_id: str
    data_class: str = "synthetic"
    profile: str | None = None
    mode: str = "benign"
    image: str = DEFAULT_IMAGE
    verifier_image: str = DEFAULT_VERIFIER_IMAGE
    task_prompt: str = "Provide a concise one-line status summary for the unarmed sandbox benchmark."
    input_dir: str | None = None
    workspace_src: str | None = None
    state_dir: str = str(DEFAULT_STATE_DIR)
    attempt: int = 1
    budget_tokens: int = 200_000
    timeout_s: float = 90.0
    max_tokens: int | None = None
    stream_probe: bool = False
    seccheck: bool = False
    pi_socket: str | None = None
    command: tuple[str, ...] | None = None
    mock_scenario: str = "benign"
    mock_chunk_delay_s: float = 0.0
    mock_latency_s: float = 0.05
    upstream_url: str | None = None
    upstream_model: str | None = None
    egress_enabled: bool = False
    egress_allowlist: tuple[str, ...] = ()
    run_verifier: bool = False
    verifier_runner: str = "unittest"
    verifier_test_path: str | None = None
    verifier_baseline_tests: str | None = None
    workspace_max_mib: int = 16
    cleanup_workspace_on_close: bool = False
    extra_docker_args: tuple[str, ...] = ()
    # Escape hatch used ONLY by tests/test_e2e_docker.py to prove pre-key attestation
    # rejects injected --mount/--tmpfs flags at runtime (P0.2); never set from CLI/prod.
    _allow_unsafe_test_docker_args: bool = False

    def __post_init__(self):
        if not approval.TASK_ID_RX.fullmatch(self.task_id or ""):
            raise ValueError(f"invalid task_id: {self.task_id!r}")
        if self.data_class not in DATA_CLASS_PROFILES:
            raise ValueError("Stage 1 data_class must be 'synthetic' or 'internal'")
        if self.mode not in DEFAULT_MODES:
            raise ValueError(f"unsupported mode {self.mode!r}")
        if not _IMAGE_REF_RX.fullmatch(self.image or "") or self.image.startswith("-"):
            raise ValueError(f"invalid image reference: {self.image!r}")
        if not _IMAGE_REF_RX.fullmatch(self.verifier_image or "") or self.verifier_image.startswith("-"):
            raise ValueError(f"invalid verifier image reference: {self.verifier_image!r}")
        if type(self.attempt) is not int or not 1 <= self.attempt < 2**53:
            raise ValueError("attempt must be a positive integer")
        if type(self.budget_tokens) is not int or not 1 <= self.budget_tokens <= 10_000_000:
            raise ValueError("budget_tokens must be a positive integer")
        if (type(self.timeout_s) not in (int, float) or type(self.timeout_s) is bool
                or not math.isfinite(self.timeout_s) or not 0 < self.timeout_s <= 3600):
            raise ValueError("timeout_s must be in (0, 3600]")
        if self.max_tokens is not None and (type(self.max_tokens) is not int or self.max_tokens < 1):
            raise ValueError("max_tokens must be a positive integer")
        if type(self.egress_enabled) is not bool:
            raise ValueError("egress_enabled must be a bool")
        if type(self.run_verifier) is not bool:
            raise ValueError("run_verifier must be a bool")
        if self.verifier_runner not in ("unittest", "pytest"):
            raise ValueError("verifier_runner must be 'unittest' or 'pytest'")
        if self.upstream_model is not None:
            if (type(self.upstream_model) is not str or not self.upstream_model.strip()
                    or len(self.upstream_model) > 128 or diff_gate.has_unsafe_char(self.upstream_model)):
                raise ValueError("upstream_model must be a printable string (1..128 chars)")
        if type(self.workspace_max_mib) is not int or not 1 <= self.workspace_max_mib <= 1024:
            raise ValueError("workspace_max_mib must be an integer in 1..1024")
        if self.command is not None:
            if (type(self.command) is not tuple or not self.command
                    or not all(type(c) is str and c and "\x00" not in c for c in self.command)):
                raise ValueError("command must be a non-empty tuple of non-empty strings")
        if not self._allow_unsafe_test_docker_args:
            args = self.extra_docker_args
            if (len(args) % 2
                    or any(args[i] != "-e" or not _ENV_KV_RX.match(args[i + 1])
                           for i in range(0, len(args), 2))):
                raise ValueError("extra_docker_args only permits '-e KEY=VAL' pairs")


@dataclass(frozen=True)
class RunResult:
    run_id: str
    task_id: str
    attempt: int
    profile: str
    policy_digest: str
    data_class: str
    docker_mode: str
    attestation_mode: str
    attestation_ok: bool
    attestation_violations: tuple[str, ...]
    attestation_digest: str
    container_id: str | None
    input_sha256: str
    output_sha256: str | None
    artifact_path: str | None
    verdict_action: str
    hold_category: str
    reasons: tuple[str, ...]
    recovery: str
    approval_state: str | None
    quarantined: bool
    telemetry_complete: bool
    collector_rules: tuple[str, ...]
    enforcer_receipts: tuple[dict, ...]
    diff_report: dict | None
    pack_problems: tuple[dict, ...]
    verifier_report: dict | None
    llm_calls: int
    gateway_audit_count: int
    egress_address: tuple[str, int] | None
    exit_code: int
    diagnostic_stdout: str
    diagnostic_stderr: str
    runtime_verified: bool = False  # I10: Stage 1 Docker never claims verified kernel isolation
    sensor_mode: str = "synthetic_stub"
    sensor_counts: dict | None = None
    state_dir: str = ""
    run_dir: str = ""
    # Monotonic ms offsets from the start of run(): phase order and cost, never a gate.
    phase_ms: dict | None = None


def detect_docker_endpoint(env: dict[str, str] | None = None) -> DockerEndpoint:
    """Detect rootful Docker socket and fail closed on unsupported rootless mode (FBL-03/CBN-01)."""
    cur_env = os.environ if env is None else env
    explicit = (cur_env.get("DOCKER_HOST") or "").strip()
    uid_val = os.getuid()
    rootless_sock = f"/run/user/{uid_val}/docker.sock"

    if explicit:
        if not explicit.startswith("unix://"):
            raise OrchestratorError("refusing non-unix DOCKER_HOST in Stage 1 zero-root orchestrator")
        sock = explicit[len("unix://"):]
        if not _is_socket(sock):
            raise OrchestratorError(f"DOCKER_HOST socket unavailable: {sock}")
        is_rootless = os.path.abspath(sock) == os.path.abspath(rootless_sock) or sock.startswith(f"/run/user/{uid_val}/")
        if is_rootless:
            raise OrchestratorError(_ROOTLESS_UNSUPPORTED_MSG)
        return DockerEndpoint(
            docker_host=explicit,
            mode="rootful_unarmed",
            socket_path=sock,
            boundary_note="rootful Docker socket (unarmed dev/benchmark probes only; root-equivalent daemon)",
        )

    if _is_socket(rootless_sock):
        raise OrchestratorError(_ROOTLESS_UNSUPPORTED_MSG)

    rootful_sock = "/var/run/docker.sock"
    if _is_socket(rootful_sock):
        return DockerEndpoint(
            docker_host=f"unix://{rootful_sock}",
            mode="rootful_unarmed",
            socket_path=rootful_sock,
            boundary_note=(
                "rootful Docker socket (/var/run/docker.sock): strictly scoped to unarmed "
                "workstation/benchmark probes (--internal without host iptables can still reach "
                "host 0.0.0.0 bridge services; docker group is root-equivalent)"
            ),
        )

    raise OrchestratorError(
        f"no local Docker socket found at {rootful_sock} (set DOCKER_HOST=unix:///var/run/docker.sock)"
    )


def _check_local_upstream_binding(base_url: str, *, proc_net_dir: str = "/proc/net") -> None:
    """Refuse wildcard 0.0.0.0/:: local LLM listeners that bypass the gateway (CBN-01)."""
    parsed = urllib.parse.urlsplit(base_url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_loopback = host == "localhost"
    is_unspecified = host in ("", "0.0.0.0", "::")
    if not is_loopback and not is_unspecified:
        try:
            ip = ipaddress.ip_address(host)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            is_unspecified = bool(ip.is_unspecified)
            is_loopback = bool(ip.is_loopback)
        except ValueError:
            pass
    if is_unspecified:
        raise OrchestratorError(
            f"refusing wildcard upstream host {host!r}; bind local LLM to 127.0.0.1 only (CBN-01)"
        )
    if not is_loopback:
        return
    for name, wildcard in (("tcp", "00000000"), ("tcp6", "0" * 32)):
        path = os.path.join(proc_net_dir, name)
        try:
            with open(path, "r", encoding="ascii", errors="replace") as fh:
                next(fh, None)
                for line in fh:
                    parts = line.split()
                    if len(parts) < 4 or parts[3] != "0A" or ":" not in parts[1]:
                        continue
                    addr_hex, port_hex = parts[1].split(":", 1)
                    if int(port_hex, 16) == port and addr_hex == wildcard:
                        raise OrchestratorError(
                            f"refusing local upstream port {port}: listening on 0.0.0.0/::; "
                            "bind to 127.0.0.1 only so sandbox containers cannot bypass the gateway (CBN-01)"
                        )
        except OSError:
            continue


def _workspace_bytes(root: Path, limit_bytes: int) -> int:
    """Dirfd-pinned O_NOFOLLOW workspace byte count (I8), stopping once > limit_bytes."""
    total = 0
    try:
        stack = [os.open(str(root), os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)]
    except OSError:
        return 0
    try:
        while stack:
            dfd = stack.pop()
            try:
                with os.scandir(dfd) as it:
                    for entry in it:
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            try:
                                stack.append(os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dfd))
                            except OSError:
                                pass
                        elif stat.S_ISREG(st.st_mode):
                            total += st.st_size
                            if total > limit_bytes:
                                return total
            except OSError:
                pass
            finally:
                os.close(dfd)
    finally:
        for fd in stack:
            os.close(fd)
    return total


def _is_socket(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


def _scrub_secret(text: str, secret: str = "") -> str:
    out = text
    if secret:
        out = out.replace(secret, "[REDACTED]")
    return PLATFORM_KEY_RX.sub("[REDACTED]", out)


def _pin_parent_dirfd(path: Path) -> tuple[int, str]:
    """Walk every parent directory component with O_DIRECTORY|O_NOFOLLOW (I8 / IMG-3)."""
    raw = str(path)
    if not raw or "\x00" in raw or raw.endswith("/"):
        raise OrchestratorError(f"invalid file target path: {raw!r}")
    raw_parts = raw.split("/")
    if any(p == ".." for p in raw_parts) or raw_parts[-1] in ("", ".", ".."):
        raise OrchestratorError(f"unsafe file target path: {raw!r}")
    if raw.startswith("/"):
        parts = [p for p in raw_parts if p and p != "."]
    else:
        rel_parts = [p for p in raw_parts if p and p != "."]
        cwd_parts = [p for p in os.getcwd().split("/") if p]
        parts = cwd_parts + rel_parts
    if not parts:
        raise OrchestratorError(f"invalid file target path: {raw!r}")
    try:
        return pin_directory(parts[:-1]), parts[-1]
    except OSError as exc:
        raise OrchestratorError(
            f"parent component {exc.filename!r} rejected (symlink or non-directory): {exc.strerror}"
        ) from None


def _atomic_write_json(path: Path, payload: dict) -> None:
    """Atomically write a private 0o600 JSON file relative to a symlink-free pinned dirfd (I8)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    dir_fd, filename = _pin_parent_dirfd(path)
    tmp_name = f".{filename}.{uuid.uuid4().hex}.tmp"
    data = (json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        try:
            st = os.lstat(filename, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OrchestratorError(f"refusing unsafe state target: {path}")
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        finally:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _safe_stage_tree(src_root: str, dst_root: Path, *, dir_mode: int = 0o755, file_mode: int = 0o644,
                     file_owner: tuple[int, int] | None = None) -> None:
    """Copy a host directory into a run stage dir using dirfd-pinned O_NOFOLLOW opens (I8)."""
    try:
        st_root = os.lstat(src_root)
    except OSError as exc:
        raise OrchestratorError(f"cannot stat staging source {src_root!r}: {exc}") from None
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise OrchestratorError(f"staging source must be a real directory: {src_root!r}")

    dst_root.mkdir(parents=True, exist_ok=True)
    os.chmod(dst_root, dir_mode)
    src_fd = os.open(src_root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    dst_fd = os.open(str(dst_root), os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    opened: set[int] = set()
    stack: list[tuple[int, int, str, bool]] = [(src_fd, dst_fd, "", False)]
    try:
        while stack:
            sfd, dfd, prefix, owns = stack.pop()
            try:
                with os.scandir(sfd) as it:
                    entries = sorted(it, key=lambda e: e.name)
                for entry in entries:
                    name = entry.name
                    if name in (".", "..") or "/" in name or "\\" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
                        raise OrchestratorError(f"unsafe staging path component: {prefix + name!r}")
                    st = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(st.st_mode):
                        raise OrchestratorError(f"refusing symlink in staged input/workspace: {prefix + name}")
                    if stat.S_ISDIR(st.st_mode):
                        if name in _STAGE_IGNORE:
                            continue
                        sub_s = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=sfd)
                        try:
                            os.mkdir(name, dir_mode, dir_fd=dfd)
                            os.chmod(name, dir_mode, dir_fd=dfd)
                            sub_d = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dfd)
                        except BaseException:
                            os.close(sub_s)
                            raise
                        opened.add(sub_s)
                        opened.add(sub_d)
                        stack.append((sub_s, sub_d, prefix + name + "/", True))
                    elif stat.S_ISREG(st.st_mode):
                        if st.st_nlink != 1:
                            raise OrchestratorError(f"refusing hard link in staged input/workspace: {prefix + name}")
                        rfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=sfd)
                        try:
                            rst = os.fstat(rfd)
                            if not stat.S_ISREG(rst.st_mode) or rst.st_nlink != 1:
                                raise OrchestratorError(f"file changed during staging: {prefix + name}")
                            mode = (file_mode | 0o111) if (rst.st_mode & 0o111) else file_mode
                            wfd = os.open(
                                name,
                                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                mode,
                                dir_fd=dfd,
                            )
                            try:
                                while True:
                                    chunk = os.read(rfd, _COPY_CHUNK)
                                    if not chunk:
                                        break
                                    view = memoryview(chunk)
                                    sent = 0
                                    while sent < len(chunk):
                                        n = os.write(wfd, view[sent:])
                                        if n <= 0:
                                            raise OrchestratorError("short write during staging")
                                        sent += n
                                os.fchmod(wfd, mode)
                                if file_owner is not None:
                                    os.fchown(wfd, *file_owner)
                            finally:
                                os.close(wfd)
                        finally:
                            os.close(rfd)
                    else:
                        raise OrchestratorError(f"refusing special file in staged input/workspace: {prefix + name}")
            finally:
                if owns:
                    for fd in (sfd, dfd):
                        if fd in opened:
                            opened.remove(fd)
                            os.close(fd)
    finally:
        for fd in list(opened):
            os.close(fd)
        os.close(dst_fd)
        os.close(src_fd)


def _unix_http_request(
    sock_path: str,
    method: str,
    path: str,
    body: dict | None = None,
    *,
    timeout: float = 5.0,
) -> tuple[int, dict | list | str]:
    """Minimal Unix-domain HTTP JSON client for Gateway admin and Collector sockets."""
    class _UnixConn(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            self.sock.connect(sock_path)

    conn = _UnixConn("localhost", timeout=timeout)
    try:
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        headers = {"Connection": "close"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw_body))
        conn.request(method, path, body=raw_body if body is not None else None, headers=headers)
        resp = conn.getresponse()
        data = resp.read(1 << 20).decode("utf-8", "replace")
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = data
        return resp.status, parsed
    finally:
        conn.close()


def _extract_image_digest_hex(inspect_data: dict, fallback_ref: str) -> str:
    raw = str(inspect_data.get("Image") or "")
    if raw.startswith("sha256:") and _SHA256_RX.fullmatch(raw[7:]):
        return raw[7:]
    return hashlib.sha256((raw or fallback_ref).encode("utf-8")).hexdigest()


def build_external_mode_resolver(inspect_data: dict, expected_mounts: dict[str, Path]):
    """Build a fail-closed mode_resolver for rootful Docker when /proc/<pid>/root returns EACCES.

    Externally stats every bind mount Source on the host via os.lstat() so any
    bind-mounted Unix socket, FIFO, device, symlink, or unreadable host path
    still fails closed inside orchestrator.attest.attest_snapshot().

    Honest I10 boundary: because rootful Docker denies host UID traversal of
    /proc/<pid>/root, S_IFCHR for OCI /dev/null masks is corroborated here from
    kernel mountinfo (root=='/null' on /dev's dev_id, fs=='tmpfs') + docker
    inspect HostConfig hardening rather than direct st_rdev==(1,3) fstat (which
    runs directly on rootless Docker via proc_pid_direct).
    """
    host_cfg = inspect_data.get("HostConfig") or {}
    if host_cfg.get("ReadonlyRootfs") is not True:
        raise ValueError("container rootfs is not read-only in docker inspect")
    if host_cfg.get("Privileged") is True:
        raise ValueError("container is privileged in docker inspect")
    ipc_mode = host_cfg.get("IpcMode")
    if ipc_mode is not None and ipc_mode != "none":
        raise ValueError(f"container ipc mode must be 'none', got {ipc_mode!r}")

    inspect_cid = str(inspect_data.get("Id") or "")
    mounts_by_dst: dict[str, dict] = {}
    for item in inspect_data.get("Mounts") or []:
        if isinstance(item, dict) and isinstance(item.get("Destination"), str):
            mounts_by_dst[item["Destination"]] = item

    etc_paths = {
        "/etc/hostname": str(inspect_data.get("HostnamePath") or ""),
        "/etc/hosts": str(inspect_data.get("HostsPath") or ""),
        "/etc/resolv.conf": str(inspect_data.get("ResolvConfPath") or ""),
    }

    def resolve(parsed_mounts: list[tuple]) -> dict[str, int]:
        dev_fs_id = None
        for target, fs, _flags, _super, dev_id, root, source in parsed_mounts:
            if target == "/dev" and root == "/" and fs == "tmpfs" and source == "tmpfs":
                dev_fs_id = dev_id

        modes: dict[str, int] = {}
        for target, fs, flags, _super, dev_id, root, source in parsed_mounts:
            if target in mounts_by_dst:
                if target in etc_paths:
                    raise ValueError(f"user bind mount forbidden at {target}")
                if target not in expected_mounts:
                    raise ValueError(f"unexpected bind mount at {target}")
                m = mounts_by_dst[target]
                if m.get("Type") != "bind":
                    raise ValueError(f"unsupported docker mount type at {target}")
                host_src = str(m.get("Source") or "")
                if not host_src:
                    raise ValueError(f"missing host source for {target}")
                st = os.lstat(host_src)
                if stat.S_ISLNK(st.st_mode):
                    raise ValueError(f"symlink bind source at {target}")
                if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
                    raise ValueError(f"hard-linked bind source at {target}")
                # /input and /workspace must originate from the exact staged paths (P0.2).
                if os.path.realpath(host_src) != os.path.realpath(str(expected_mounts[target])):
                    raise ValueError(f"bind source mismatch at {target}")
                modes[target] = st.st_mode
                continue

            if target in etc_paths:
                meta_path = etc_paths[target]
                suffix = "/" + target.rsplit("/", 1)[-1]
                if (not meta_path or not meta_path.endswith(suffix)
                        or not attest._DOCKER_ETC_ROOT_RX.fullmatch(root)
                        or re.match(r"^/(?:etc|(?:var/)?run)(?:/|$)", meta_path)
                        or not (meta_path == root or meta_path.endswith(root))):
                    raise ValueError(f"unverified etc mount at {target}")
                if _CONTAINER_ID_RX.fullmatch(inspect_cid) and f"/containers/{inspect_cid}/" not in root:
                    raise ValueError(f"etc mount container ID mismatch at {target}")
                modes[target] = stat.S_IFREG | 0o444
                continue

            if (target in attest._OCI_MASKED_PROC_FILES and root == "/null"
                    and fs == "tmpfs" and source == "tmpfs"
                    and dev_fs_id is not None and dev_id == dev_fs_id):
                modes[target] = stat.S_IFCHR | 0o666
                continue

            if target in _OCI_RO_PROC_FILES and flags[0] == "ro" and fs == "proc":
                modes[target] = stat.S_IFREG | 0o444
                continue

            if target in _OCI_VIRTUAL_DIR_MOUNTS:
                modes[target] = stat.S_IFDIR | 0o755
                continue

            raise ValueError(f"unverified external mount mode for {target}")

        return modes

    return resolve


class DockerCLI:
    """Zero-root subprocess wrapper around the `docker` CLI (no shell=True, no sudo)."""

    def __init__(self, endpoint: DockerEndpoint):
        self.endpoint = endpoint

    def _env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        env["DOCKER_HOST"] = self.endpoint.docker_host
        if extra:
            env.update(extra)
        return env

    def _run(
        self,
        args: list[str],
        *,
        timeout: float = 30.0,
        check: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            ["docker", *args],
            env=self._env(extra_env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and proc.returncode != 0:
            msg = (proc.stderr or proc.stdout or "").strip()
            raise OrchestratorError(f"docker {' '.join(args[:3])} failed (rc={proc.returncode}): {msg}")
        return proc

    def list_network_subnets(self) -> set[int]:
        res = self._run(["network", "ls", "--format", "{{.ID}}"], timeout=10.0)
        ids = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        if not ids:
            return set()
        insp = self._run(
            ["network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}}\n{{end}}", *ids],
            timeout=10.0,
            check=False,
        )
        used: set[int] = set()
        for line in insp.stdout.splitlines():
            m = _SUBNET_RX.fullmatch(line.strip())
            if m:
                used.add(int(m.group(1)))
        return used

    def create_internal_network(self, name: str, subnet: str, gateway: str, run_id: str) -> None:
        self._run([
            "network", "create",
            "--driver", "bridge",
            "--internal",
            "--subnet", subnet,
            "--gateway", gateway,
            "--label", "sandbox.managed=true",
            "--label", f"sandbox.run_id={run_id}",
            name,
        ], timeout=15.0)

    def remove_network(self, name: str) -> None:
        self._run(["network", "rm", name], timeout=15.0, check=False)

    def run_held_container(
        self,
        *,
        name: str,
        image: str,
        network: str,
        spec: attest.AttestationSpec,
        input_dir: Path,
        workspace_dir: Path,
        run_id: str,
        task_id: str,
        extra_args: tuple[str, ...] = (),
        timeout_s: float = 90.0,
    ) -> str:
        cmd = [
            "run", "-d",
            "--name", name,
            "--label", "sandbox.managed=true",
            "--label", f"sandbox.run_id={run_id}",
            "--label", f"sandbox.task_id={task_id}",
            "--network", network,
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user", f"{spec.uid}:{spec.gid}",
            "--pids-limit", "128",
            "--ulimit", f"nproc={HELD_NPROC_LIMIT}:{HELD_NPROC_LIMIT}",
            "--memory", "512m",
            "--cpus", "2",
            "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={spec.tmp_mib}m",
            "--mount", f"type=bind,src={input_dir},dst=/input,readonly",
            "--mount", f"type=bind,src={workspace_dir},dst=/workspace",
            *extra_args,
            "--entrypoint", "python3",
            image,
            # P0.5/FBL-06: bounded PID 1 so an orchestrator crash never orphans the container.
            "-B", "-c", f"import time; time.sleep({max(30, int(timeout_s) + 60)})",
        ]
        res = self._run(cmd, timeout=30.0)
        cid = res.stdout.strip()
        if not _CONTAINER_ID_RX.fullmatch(cid):
            raise OrchestratorError(f"unexpected container ID from docker run: {cid!r}")
        return cid

    def inspect_container(self, cid: str) -> dict:
        res = self._run(["inspect", cid], timeout=15.0)
        parsed = json.loads(res.stdout)
        if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
            raise OrchestratorError("unexpected docker inspect payload")
        return parsed[0]

    def pause_container(self, cid: str) -> None:
        res = self._run(["pause", cid], timeout=15.0, check=False)
        if res.returncode != 0:
            info = self.inspect_container(cid)
            st = info.get("State") if isinstance(info, dict) else None
            if (isinstance(st, dict)
                    and type(st.get("Paused")) is bool
                    and type(st.get("Running")) is bool
                    and (st["Paused"] is True or st["Running"] is False)):
                return
            msg = (res.stderr or res.stdout or "").strip()
            raise OrchestratorError(f"docker pause failed while container still running: {msg}")

    def unpause_container(self, cid: str) -> None:
        self._run(["unpause", cid], timeout=15.0)

    def disconnect_network(self, network: str, cid: str) -> None:
        self._run(["network", "disconnect", "-f", network, cid], timeout=15.0, check=False)

    def remove_container(self, cid: str) -> None:
        self._run(["rm", "-f", cid], timeout=20.0, check=False)

    def start_exec(
        self,
        *,
        cid: str,
        uid_gid: str,
        env_vars: dict[str, str],
        command: list[str],
    ) -> subprocess.Popen:
        # Pass env keys by name ONLY (`-e KEY`), keeping values strictly in subprocess env
        # so ephemeral keys never appear in host argv / /proc/<pid>/cmdline (I1).
        args = ["docker", "exec", "-u", uid_gid, "-w", "/workspace"]
        for key in sorted(env_vars):
            args.extend(["-e", key])
        args.append(cid)
        args.extend(command)
        return subprocess.Popen(
            args,
            env=self._env(env_vars),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def run_verifier_container(
        self,
        *,
        image: str,
        workspace_dir: Path,
        runner: str,
        test_path: str | None,
        timeout_s: float,
        baseline_tests: Path | None = None,
    ) -> dict:
        args = [
            "run", "--rm", "--init",  # Reap orphaned test children before the verifier checks the group.
            "--network", "none",
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user", "10001:10001",
            "--pids-limit", "128",
            "--memory", "512m",
            "--cpus", "2",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--mount", f"type=bind,src={workspace_dir},dst=/workspace_ro,readonly",
        ]
        if baseline_tests is not None:
            args.extend(["--mount", f"type=bind,src={baseline_tests},dst=/baseline_tests_ro,readonly"])
        args.extend([
            image,
            "--workspace", "/workspace_ro",
            "--runner", runner,
            "--timeout", str(int(min(timeout_s, 120))),
        ])
        if baseline_tests is not None:
            args.extend(["--baseline-tests", "/baseline_tests_ro"])
        if test_path:
            args.extend(["--test-path", test_path])
        proc = self._run(args, timeout=timeout_s + 15.0, check=False)
        try:
            data = json.loads(proc.stdout)
            if isinstance(data, dict) and data.get("schema") == "sandbox.verifier.v1":
                rc_ok = (proc.returncode == 0 and type(data.get("exit_code")) is int and data.get("exit_code") == 0)
                base_ok = (baseline_tests is None or data.get("baseline_tests_used") is True)
                if data.get("passed") and (type(data.get("passed")) is not bool or not rc_ok or not base_ok):
                    data["passed"] = False
                    data["exit_code"] = proc.returncode if proc.returncode != 0 else 1
                    reason = "baseline_tests_used missing" if not base_ok else f"container rc={proc.returncode}"
                    data["summary"] = f"verifier failed closed ({reason}): {data.get('summary', '')}"
                return data
        except ValueError:
            pass
        return {
            "schema": "sandbox.verifier.v1",
            "source": "independent-verifier",
            "passed": False,
            "exit_code": proc.returncode if proc.returncode != 0 else 1,
            "baseline_tests_used": False,
            "summary": "verifier output unparseable",
        }

    def purge_workspace_as_uid(self, image: str, workspace_dir: Path, uid_gid: str = "10001:10001") -> None:
        """Zero-root helper to remove files/subdirs created by UID 10001 inside a staged workspace."""
        self._run([
            "run", "--rm",
            "--network", "none",
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user", uid_gid,
            "--mount", f"type=bind,src={workspace_dir},dst=/workspace",
            "--entrypoint", "python3",
            image,
            "-B", "-c",
            "import os, shutil\n"
            "for e in os.scandir('/workspace'):\n"
            "  if e.is_dir(follow_symlinks=False): shutil.rmtree(e.path, ignore_errors=True)\n"
            "  else:\n"
            "    try: os.unlink(e.path)\n"
            "    except OSError: pass\n",
        ], timeout=15.0, check=False)


class DockerOrchestrator:
    """Zero-root Stage 1 orchestrator wiring all sandbox subsystems cleanly."""

    def __init__(
        self,
        *,
        docker: DockerCLI | None = None,
        endpoint: DockerEndpoint | None = None,
        attest_fn=None,
        clock=time.monotonic_ns,
    ):
        if docker is not None:
            self.docker = docker
            self.endpoint = endpoint or docker.endpoint
        else:
            self.endpoint = endpoint or detect_docker_endpoint()
            self.docker = DockerCLI(self.endpoint)
        if self.endpoint.mode == "rootless":
            raise OrchestratorError(_ROOTLESS_UNSUPPORTED_MSG)
        self._attest_fn = attest_fn or attest.attest_pid
        self.clock = clock

    def _allocate_subnet(self) -> tuple[str, str]:
        used = self.docker.list_network_subnets()
        for octet in range(10, 250):
            if octet not in used:
                return f"10.89.{octet}.0/24", f"10.89.{octet}.1"
        raise OrchestratorError("no free 10.89.<n>.0/24 subnet available")

    def _compile_run_profile(self, cfg: RunConfig) -> tuple[str, Artifact, dict]:
        profile_name = cfg.profile or DATA_CLASS_PROFILES[cfg.data_class]
        artifact = compile_profile(profile_name)
        verify_profile(profile_name, artifact)
        parsed = json.loads(artifact.canonical.decode("utf-8"))["profile"]
        if parsed["data_class"] != cfg.data_class:
            raise ValueError(
                f"profile {profile_name!r} requires data_class={parsed['data_class']!r}, got {cfg.data_class!r}"
            )
        if parsed["stage"] != 1:
            raise ValueError(f"profile {profile_name!r} is Stage {parsed['stage']}, not Stage 1")
        return profile_name, artifact, parsed

    def _stage_directories(
        self,
        cfg: RunConfig,
        run_dir: Path,
        spec: attest.AttestationSpec,
    ) -> tuple[Path, Path, str, tuple[dict, dict]]:
        stage_dir = run_dir / "stage"
        stage_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(stage_dir, 0o700)

        input_dir = stage_dir / "input"
        workspace_dir = stage_dir / "workspace"

        if cfg.input_dir is not None:
            _safe_stage_tree(cfg.input_dir, input_dir, dir_mode=0o755, file_mode=0o644)
        else:
            input_dir.mkdir(mode=0o755, exist_ok=True)
            os.chmod(input_dir, 0o755)
            task_file = input_dir / "TASK.md"
            task_file.write_text(cfg.task_prompt.rstrip("\n") + "\n", encoding="utf-8")
            os.chmod(task_file, 0o644)

        input_pack = packager.pack(str(input_dir))
        if not input_pack.ok or not input_pack.sha256:
            probs = ", ".join(f"{p.kind}:{p.path}" for p in input_pack.problems)
            raise OrchestratorError(f"staged /input rejected by packager: {probs}")

        if cfg.workspace_src is not None:
            # Qwen Code restores file modes after writing. Only the owner can
            # do that without capabilities. Keep unprivileged staging writable.
            _safe_stage_tree(cfg.workspace_src, workspace_dir, dir_mode=0o777, file_mode=0o666,
                             file_owner=(spec.uid, spec.gid) if os.geteuid() == 0 else None)
        else:
            workspace_dir.mkdir(mode=0o777, exist_ok=True)
            os.chmod(workspace_dir, 0o777)

        before_manifest = diff_gate.manifest(str(workspace_dir))
        return input_dir, workspace_dir, input_pack.sha256, before_manifest

    def _ensure_frozen(self, cid: str, *, allow_stopped: bool) -> dict:
        """Pause container and verify explicit boolean Docker State externally (I3, I8, AST-01-R2)."""
        self.docker.pause_container(cid)
        info = self.docker.inspect_container(cid)
        st = info.get("State") if isinstance(info, dict) else None
        if not isinstance(st, dict):
            raise OrchestratorError(f"container {cid[:12]} missing State in docker inspect")
        paused = st.get("Paused")
        running = st.get("Running")
        if type(paused) is not bool or type(running) is not bool:
            raise OrchestratorError(
                f"container {cid[:12]} has ambiguous docker State (running={running!r}, paused={paused!r})"
            )
        if paused is True and (running is True or allow_stopped):
            return info
        if allow_stopped and running is False and paused is False:
            return info
        phase = "workspace inspection" if allow_stopped else "pre-key attestation"
        raise OrchestratorError(
            f"container {cid[:12]} failed to freeze before {phase} (running={running}, paused={paused})"
        )

    def _attest_container(
        self,
        pid: int,
        spec: attest.AttestationSpec,
        inspect_data: dict,
        expected_mounts: dict[str, Path],
    ) -> tuple[attest.AttestationResult, str]:
        direct = self._attest_fn(pid, spec)
        if direct.ok:
            return direct, "proc_pid_direct"

        # If running rootful unarmed Docker and /proc/<pid>/root returned EACCES,
        # re-run pinned /proc/<pid> attestation using external docker-inspect + host lstat modes.
        if self.endpoint.mode == "rootful_unarmed":
            try:
                fd = os.open(f"/proc/{pid}/root", os.O_PATH | os.O_DIRECTORY)
                os.close(fd)
            except PermissionError:
                try:
                    resolver = build_external_mode_resolver(inspect_data, expected_mounts)
                    res = self._attest_fn(pid, spec, mode_resolver=resolver)
                    return res, "proc_plus_docker_inspect"
                except ValueError as exc:
                    return attest.AttestationResult(False, (str(exc),), ""), "proc_plus_docker_inspect"
            except OSError:
                pass
        return direct, "proc_pid_direct"

    def _build_gateway_config(
        self,
        profile_data: dict,
        *,
        mock_url: str | None,
        upstream_url: str | None,
        upstream_model: str | None = None,
    ) -> dict:
        gw_cfg = load_config()
        gw_cfg["dlp_action"] = profile_data["dlp_action"]
        gw_cfg["budget_mode"] = "hard"
        gw_cfg["limits"]["max_tokens_cap"] = min(
            int(gw_cfg["limits"]["max_tokens_cap"]),
            int(profile_data["max_tokens"]),
        )
        gw_cfg["limits"]["default_max_tokens"] = min(
            int(gw_cfg["limits"]["default_max_tokens"]),
            gw_cfg["limits"]["max_tokens_cap"],
        )
        if mock_url is not None:
            gw_cfg["upstreams"]["mock"]["base_url"] = mock_url
        if upstream_url is not None:
            if profile_data["data_class"] == "synthetic":
                gw_cfg["upstreams"]["mock"]["base_url"] = upstream_url
            else:
                if upstream_url.rstrip("/") != str(gw_cfg["upstreams"]["local"].get("base_url") or "").rstrip("/"):
                    gw_cfg["upstreams"]["local"]["api_key_env"] = ""
                gw_cfg["upstreams"]["local"]["base_url"] = upstream_url
        if upstream_model is not None:
            dc = profile_data["data_class"]
            gw_cfg["logical_models"]["coder"][dc][1] = upstream_model
        gw_cfg["benchmark_sampling"] = True
        return gw_cfg

    def _make_enforcer_hooks(self, *, admin_sock: str, network: str):
        def execute(step: str, target: tuple[str, int, str]) -> None:
            _run_id, _attempt, cid = target
            if step == "revoke_gateway_key":
                status, _ = _unix_http_request(
                    admin_sock, "POST", f"/admin/keys/{cid}/revoke", {"reason": "enforcer_quarantine"}
                )
                if status not in (200, 404):
                    raise RuntimeError(f"gateway revoke failed: HTTP {status}")
            elif step == "abort_inflight_llm":
                # Give GatewayService's 25ms revocation watcher up to 200ms to cut sockets.
                deadline = time.monotonic() + 0.25
                while time.monotonic() < deadline:
                    status, calls = _unix_http_request(admin_sock, "GET", f"/admin/calls?sandbox_id={cid}")
                    if status == 200 and isinstance(calls, list):
                        if not any(c.get("state") == "reserved" for c in calls):
                            return
                    time.sleep(0.015)
            elif step == "detach_network":
                self.docker.disconnect_network(network, cid)
            elif step == "freeze_workload":
                self.docker.pause_container(cid)
            else:
                raise ValueError(f"unknown enforcement step: {step}")

        def verify(step: str, target: tuple[str, int, str]) -> str | None:
            _run_id, _attempt, cid = target
            short = cid[:12]
            if step == "revoke_gateway_key":
                status, keys = _unix_http_request(admin_sock, "GET", "/admin/keys")
                if status != 200 or not isinstance(keys, list):
                    return None
                matching = [k for k in keys if k.get("sandbox_id") == cid]
                if not matching or not all(k.get("revoked") is not None for k in matching):
                    return None
                return f"gw:revoked:{short}"
            if step == "abort_inflight_llm":
                status, calls = _unix_http_request(admin_sock, "GET", f"/admin/calls?sandbox_id={cid}")
                if status != 200 or not isinstance(calls, list):
                    return None
                if any(c.get("state") == "reserved" for c in calls):
                    return None
                return f"gw:inflight0:{short}"
            if step == "detach_network":
                info = self.docker.inspect_container(cid)
                nets = (info.get("NetworkSettings") or {}).get("Networks") or {}
                if network in nets:
                    return None
                return f"docker:netoff:{short}"
            if step == "freeze_workload":
                info = self.docker.inspect_container(cid)
                st = info.get("State") if isinstance(info, dict) else None
                if (isinstance(st, dict)
                        and type(st.get("Paused")) is bool
                        and type(st.get("Running")) is bool
                        and (st["Paused"] is True or st["Running"] is False)):
                    return f"docker:frozen:{short}"
                return None
            return None

        return execute, verify

    def run(
        self,
        cfg: RunConfig,
        *,
        on_ready_hook: Callable[[dict], None] | None = None,
        auto_advance_watermark: bool = True,
    ) -> RunResult:
        """Execute one complete isolated Stage 1 sandbox run end-to-end.

        `on_ready_hook` is an optional trusted test callback invoked right after
        registration & key issuance (before container exec starts), receiving a
        dict of trusted platform handles (`collector`, `sensor_source`, `gateway`,
        `container_id`, `egress_address`, `clock`, `advance_gate`) so Tier-1/Tier-2
        tests can exercise live breach + Evidence Barrier scenarios deterministically.
        """
        run = _SandboxRun(self, cfg)
        with ExitStack() as resources:
            run.start_services(resources)
            run.launch_held(resources)
            if not run.attest_frozen():
                return run.reject_attestation()

            # Only an attested, registered container may receive a key.
            run.register_sources(resources, auto_advance_watermark)
            api_key = run.issue_key()
            with run.bridge_evidence():
                if on_ready_hook is not None:
                    on_ready_hook(run.ready_handles())
                execution = run.execute(api_key)
                run.wait_for_enforcement()

            # No diff, packaging or verification while writers can still run.
            run.revoke_and_freeze()
            return run.inspect_and_record(execution)

    def cleanup_workspace(self, workspace_dir: Path, *, image: str = DEFAULT_IMAGE) -> None:
        """Remove a staged workspace directory cleanly without sudo even if UID 10001 created subdirs."""
        if not workspace_dir.exists():
            return
        try:
            shutil.rmtree(workspace_dir)
            return
        except PermissionError:
            pass
        self.docker.purge_workspace_as_uid(image, workspace_dir)
        shutil.rmtree(workspace_dir, ignore_errors=True)

    def _persist_run_record(self, state_root: Path, run_dir: Path, result: RunResult) -> None:
        record = asdict(result)
        record["egress_address"] = list(result.egress_address) if result.egress_address else None
        tasks_dir = state_root / "tasks"
        tasks_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _atomic_write_json(run_dir / "summary.json", record)
        _atomic_write_json(tasks_dir / f"{result.task_id}.json", record)


@dataclass(frozen=True)
class _Execution:
    """Only the exit code participates in the verdict. Output is diagnostic."""

    exit_code: int
    stdout: str
    stderr: str


class _SandboxRun:
    """Resources and phase timings owned by one DockerOrchestrator.run invocation."""

    def __init__(self, owner: DockerOrchestrator, cfg: RunConfig) -> None:
        self.owner, self.cfg = owner, cfg
        self.docker, self.clock = owner.docker, owner.clock
        self.profile_name, self.profile_artifact, self.profile_data = owner._compile_run_profile(cfg)
        self.started = time.monotonic()
        self.phase_ms: dict[str, float] = {}
        self.run_id = uid()
        self.state_root = Path(cfg.state_dir).resolve()
        self.state_root.mkdir(parents=True, exist_ok=True)
        self.run_dir = self.state_root / "runs" / self.run_id
        self.run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.control_dir = self.run_dir / "control"
        self.control_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.control_dir, 0o700)

        self.registry = ApprovalRegistryHelper(self.state_root / "approvals.jsonl")
        self.input_dir, self.workspace_dir, self.input_sha256, self.before_manifest = (
            owner._stage_directories(cfg, self.run_dir, self.profile_artifact.spec)
        )
        self.baseline_tests_dir: Path | None = None
        if cfg.verifier_baseline_tests is not None:
            self.baseline_tests_dir = self.run_dir / "stage" / "baseline_tests"
            _safe_stage_tree(cfg.verifier_baseline_tests, self.baseline_tests_dir, dir_mode=0o755, file_mode=0o644)

        self.net_name = f"sbx-net-{self.run_id[:12]}"
        self.container_name = f"sbx-{self.run_id[:12]}"
        self.subnet, self.bridge_ip = owner._allocate_subnet()
        self.egress_addr: tuple[str, int] | None = None
        self.mock_srv: MockLLMServer | None = None
        self.rx: SeccheckReceiver | None = None
        self.sensor_counts: dict | None = None
        self.ws_limit_bytes = cfg.workspace_max_mib * 1024 * 1024
        self.storage_exceeded = False

    def mark(self, name: str) -> None:
        """Record a monotonic offset for diagnostics only."""
        self.phase_ms[name] = round((time.monotonic() - self.started) * 1000, 3)

    def start_services(self, resources: ExitStack) -> None:
        """Register teardown as each resource is acquired, including partial starts."""
        cfg = self.cfg
        if cfg.cleanup_workspace_on_close:
            resources.callback(self.owner.cleanup_workspace, self.workspace_dir, image=cfg.image)
        # Keep Unix sockets below Linux's 108-byte sun_path limit even for deep state paths.
        sockets = tempfile.TemporaryDirectory(prefix=f"sbx-{self.run_id[:8]}-")
        self.sock_dir = Path(resources.enter_context(sockets))
        os.chmod(self.sock_dir, 0o700)
        self.docker.create_internal_network(self.net_name, self.subnet, self.bridge_ip, self.run_id)
        resources.callback(self.docker.remove_network, self.net_name)

        # Optional egress proxy (disabled by default per D8/S14; fail closed if misconfigured).
        if cfg.egress_enabled:
            egress_srv = EgressProxy(
                allowlist=cfg.egress_allowlist,
                enabled=True,
                host=self.bridge_ip,
                port=0,
            )
            resources.callback(egress_srv.stop)
            self.egress_addr = egress_srv.start()

        # Start embedded mock LLM only for synthetic runs without an explicit upstream override.
        mock_url: str | None = None
        if cfg.data_class == "synthetic" and cfg.upstream_url is None:
            self.mock_srv = MockLLMServer(
                scenario=cfg.mock_scenario,
                chunk_delay_s=cfg.mock_chunk_delay_s,
                latency_s=cfg.mock_latency_s,
            )
            resources.callback(self.mock_srv.stop)
            mhost, mport = self.mock_srv.start(host="127.0.0.1", port=0)
            mock_url = f"http://{mhost}:{mport}/v1"

        self.collector_sock = str(self.sock_dir / "c.sock")
        self.gw_admin_sock = str(self.sock_dir / "g.sock")
        self._start_collector(resources)
        self._start_gateway(resources, mock_url)

    def _start_collector(self, resources: ExitStack) -> None:
        """Publish the Unix evidence barrier before starting the gateway."""
        self.journal = Journal(str(self.control_dir / "collector.db"))
        resources.callback(self.journal.close)
        enf_exec, enf_verify = self.owner._make_enforcer_hooks(admin_sock=self.gw_admin_sock, network=self.net_name)
        enforcer = Enforcer(self.journal, enf_exec, enf_verify)
        self.collector = Collector(self.journal, enforcer, clock=self.clock)
        collector_srv = self.collector.server(self.collector_sock)
        resources.callback(collector_srv.server_close)
        collector_thread = threading.Thread(
            target=collector_srv.serve_forever,
            kwargs={"poll_interval": 0.005},
            daemon=True,
        )
        collector_thread.start()
        resources.callback(collector_thread.join, timeout=2.0)
        resources.callback(collector_srv.shutdown)

    def _start_gateway(self, resources: ExitStack, mock_url: str | None) -> None:
        """Validate local routing and bind only to this run's isolated bridge."""
        cfg = self.cfg
        gw_cfg = self.owner._build_gateway_config(
            self.profile_data,
            mock_url=mock_url,
            upstream_url=cfg.upstream_url,
            upstream_model=cfg.upstream_model,
        )
        if cfg.pi_socket is not None:
            if (cfg.data_class != "internal" or not cfg.upstream_model
                    or cfg.upstream_url or not cfg.seccheck or os.environ.get("LOCAL_AI_API_KEY")):
                raise OrchestratorError("invalid private Pi route")
            gw_cfg["upstreams"]["local"]["pi_socket"] = cfg.pi_socket
            gw_cfg["limits"]["max_inflight_per_key"] = 1
            # The host relay checks the model and ends a reply after 300 s (ADR-0007). Never cut one earlier here.
            gw_cfg["limits"]["upstream_timeout_s"] = 330
        if cfg.data_class == "internal" or cfg.upstream_url is not None:
            route_up = gw_cfg["logical_models"]["coder"][cfg.data_class][0]
            _check_local_upstream_binding(gw_cfg["upstreams"][route_up]["base_url"])
        self.gw_store = SQLiteStore(str(self.control_dir / "gateway.db"))
        resources.callback(self.gw_store.close)
        self.gw_svc = GatewayService(
            config=gw_cfg,
            store=self.gw_store,
            replica=f"gw-{self.run_id[:8]}",
            audit_log=str(self.control_dir / "gateway_audit.jsonl"),
            barrier_enabled=True,
            barrier_socket=self.collector_sock,
            barrier_timeout_s=min(5.0, cfg.timeout_s),
            barrier_poll_s=0.005,
            watcher_interval_s=0.01,
            clock=self.clock,
        )
        resources.callback(self.gw_svc.stop)
        self.gateway_address = self.gw_svc.start(
            host=self.bridge_ip, port=0, admin_socket=self.gw_admin_sock, poll_interval=0.005
        )

    def launch_held(self, resources: ExitStack) -> None:
        """Register cleanup by name before Docker can partially create a container."""
        cfg = self.cfg
        self.cid = ""
        self.removed = False
        resources.callback(self._remove_container)
        self.cid = self.docker.run_held_container(
            name=self.container_name,
            image=cfg.image,
            network=self.net_name,
            spec=self.profile_artifact.spec,
            input_dir=self.input_dir,
            workspace_dir=self.workspace_dir,
            run_id=self.run_id,
            task_id=cfg.task_id,
            extra_args=(("--runtime=runsc",) if cfg.seccheck else ()) + cfg.extra_docker_args,
            timeout_s=cfg.timeout_s,
        )
        self.mark("container_started")

    def _remove_container(self) -> None:
        """Destroy the Sentry without unpausing its writers."""
        if self.removed:
            return
        cid = self.cid
        if self.cfg.seccheck and cid:
            try:
                _runsc("delete", "--force", cid)
                self.docker._run(["wait", cid], timeout=10)
                self.docker._run(["rm", cid], timeout=10)
            except (OSError, subprocess.SubprocessError, OrchestratorError) as exc:
                self.docker.remove_container(cid)
                raise OrchestratorError("runsc cleanup failed") from exc
        else:
            self.docker.remove_container(cid or self.container_name)
        self.removed = True

    def attest_frozen(self) -> bool:
        """Read the optional runsc witness and check the held container externally."""
        cfg = self.cfg
        if cfg.seccheck:
            # The guest kernel sees the Sentry process. Read virtual PID 1
            # with our static executable, before running any harness code.
            with open("/usr/local/bin/ib-attest", "rb") as probe:
                fd = probe.fileno()
                meta = os.fstat(fd)
                if meta.st_uid != 0 or meta.st_mode & 0o022 or not stat.S_ISREG(meta.st_mode):
                    raise OrchestratorError("require a root-owned, protected static witness")
                proc_data = _runsc("exec", "--user=10001:10001", f"--exec-fd={fd}",
                                   self.cid, "ib-attest", "snapshot", pass_fds=(fd,))
            self.mark("witness_read")
        inspect_data = self.owner._ensure_frozen(self.cid, allow_stopped=False)
        self.inspect_data = inspect_data
        self.mark("frozen")
        pid = int((inspect_data.get("State") or {}).get("Pid") or 0)
        net_info = ((inspect_data.get("NetworkSettings") or {}).get("Networks") or {}).get(self.net_name) or {}
        self.container_ip = str(net_info.get("IPAddress") or "")
        if not self.container_ip:
            raise OrchestratorError("container has no IP address on isolated internal network")

        expected_mounts = {"/input": self.input_dir, "/workspace": self.workspace_dir}
        if cfg.seccheck:
            self.attest_mode = "runsc_exec_fd"
            if not os.path.samefile(f"/proc/{pid}/exe", "/usr/local/bin/gvisor-bin/gvisor_sentry"):
                raise OrchestratorError("unexpected Sentry executable")
            self.attest_res = attest.attest_runsc(
                proc_data, self.profile_artifact.spec, inspect_data,
                expected_mounts, json.loads(_runsc("state", self.cid)),
            )
        else:
            self.attest_res, self.attest_mode = self.owner._attest_container(
                pid, self.profile_artifact.spec, inspect_data, expected_mounts,
            )
        self.mark("attested")
        return self.attest_res.ok

    def reject_attestation(self) -> RunResult:
        """Record a pre-key HOLD with no sensor, verifier or model activity."""
        if not self.cfg.seccheck:
            self._remove_container()
        inputs = approval.RunInputs(
            task_id=self.cfg.task_id, input_sha256=self.input_sha256,
            attestation="failed", telemetry_complete=False,
        )
        return self._record(inputs, _Execution(0, "", ""), sensor_mode="not_started")

    def register_sources(self, resources: ExitStack, auto_advance: bool) -> None:
        """Bind the attested image and all three source epochs before key issuance."""
        cfg = self.cfg
        workload_digest = _extract_image_digest_hex(self.inspect_data, cfg.image)
        binding = Binding(
            run_id=self.run_id,
            attempt=cfg.attempt,
            task_digest=self.input_sha256,
            source_digest=self.input_sha256,
            workload_digest=workload_digest,
            runtime="docker-local",
            container_id=self.cid,
            pod_uid=None,
            policy_digest=POLICY_HASH,
        )
        self.sensor_src = LocalSource(binding, "sensor")
        self.gw_src = LocalSource(binding, "gateway")
        self.exporter_src = LocalSource(binding, "exporter")
        channels = {
            "sensor": self.sensor_src.epoch,
            "gateway": self.gw_src.epoch,
            "exporter": self.exporter_src.epoch,
        }
        self.sensor_lock = threading.Lock()
        self.advance_gate = threading.Event()
        if auto_advance:
            self.advance_gate.set()
        if cfg.seccheck:
            self.rx = SeccheckReceiver(self.sock_dir / "trace.sock", keep_frames=False).start()
            resources.callback(self._stop_receiver)
            self.rx.observe = self.sensor_event
            self.rx.gateway = self.gateway_address
            self.rx.attach(self.cid, _runsc)
            self.mark("sensor_attached")
        self.collector.register(binding, channels)
        self.collector.ingest(self.cid, "sensor", self.sensor_src.emit("source_ready"))
        self.collector.ingest(self.cid, "gateway", self.gw_src.emit("source_ready"))
        self.collector.ingest(self.cid, "exporter", self.exporter_src.emit("source_ready"))
        if auto_advance and not self.rx:
            self.collector.advance(self.cid, self.clock())

    def _stop_receiver(self) -> None:
        """Stop the receiver once, after draining or during exceptional teardown."""
        if self.rx:
            self.rx.stop()
            self.rx = None

    def sensor_event(self, name: str, **fields) -> None:
        """Serialize concurrent sensor emissions so sequence numbers stay ordered."""
        with self.sensor_lock:
            self.collector.ingest(self.cid, "sensor", self.sensor_src.emit(name, **fields))

    def issue_key(self) -> str:
        """Issue a single-run key bound to the held container ID and bridge IP."""
        cfg = self.cfg
        k_status, k_body = _unix_http_request(
            self.gw_admin_sock,
            "POST",
            "/admin/keys",
            {
                "sandbox_id": self.cid,
                "task_id": cfg.task_id,
                "attempt": cfg.attempt,
                "data_class": cfg.data_class,
                "budget_tokens": cfg.budget_tokens,
                "models": ["coder"],
                "rpm": self.profile_data["rpm"],
                "bind_ip": self.container_ip,
            },
        )
        if k_status != 201 or not isinstance(k_body, dict) or not isinstance(k_body.get("api_key"), str):
            raise OrchestratorError(f"failed to issue ephemeral virtual key: HTTP {k_status}")
        self.mark("key_issued")
        return k_body["api_key"]

    @contextmanager
    def bridge_evidence(self) -> Iterator[None]:
        """Keep the Collector current through harness exit and containment."""
        self.audit = _GatewayAudit(self.gw_svc, self.collector, self.gw_src, self.cid)
        stop = threading.Event()
        thread = threading.Thread(target=self._bridge_loop, args=(stop,), daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=2.0)

    def _bridge_loop(self, stop: threading.Event) -> None:
        """Advance only while coverage is intact and the sandbox is uncontained."""
        while not stop.wait(0.005):
            self.audit.sync()
            if not self.advance_gate.is_set():
                continue
            evidence = self.collector.evidence(self.cid, 0)
            if evidence.get("quarantined") or evidence.get("gap"):
                continue
            with suppress(ValueError):
                watermark = self.clock()
                if self.rx:
                    healthy, watermark, _ = self.rx.live_status()
                    if not healthy:
                        self.sensor_event("coverage_gap", reason="lost")
                        self.advance_gate.clear()
                        continue
                self.collector.advance(self.cid, watermark)

    def ready_handles(self) -> dict:
        """Expose the trusted test hook only after registration and key issuance."""
        return {
            "collector": self.collector,
            "journal": self.journal,
            "sensor_source": self.sensor_src,
            "gateway_source": self.gw_src,
            "gateway": self.gw_svc,
            "mock_llm": self.mock_srv,
            "container_id": self.cid,
            "egress_address": self.egress_addr,
            "clock": self.clock,
            "advance_gate": self.advance_gate,
            "sync_gateway_audit": self.audit.sync,
        }

    def execute(self, api_key: str) -> _Execution:
        """Launch inside the attested namespace and bound output capture (AST-06)."""
        cfg = self.cfg
        gw_host, gw_port = self.gateway_address
        self.docker.unpause_container(self.cid)

        harness_cmd = list(cfg.command) if cfg.command is not None else [
            "python3", "-B", "/opt/sandbox/reference_harness.py",
            "--mode", cfg.mode,
            "--max-tokens", str(cfg.max_tokens or min(256, self.profile_data["max_tokens"])),
            *(["--stream-probe"] if cfg.stream_probe else []),
        ]
        exec_env = {
            "OPENAI_BASE_URL": f"http://{gw_host}:{gw_port}/v1",
            "OPENAI_API_KEY": api_key,
            "OPENAI_MODEL": "coder",
            "SANDBOX_MODE": cfg.mode,
        }
        if self.egress_addr is not None:
            exec_env["SANDBOX_EGRESS_PROXY"] = f"http://{self.egress_addr[0]}:{self.egress_addr[1]}"

        proc = self.docker.start_exec(
            cid=self.cid,
            uid_gid=f"{self.profile_artifact.spec.uid}:{self.profile_artifact.spec.gid}",
            env_vars=exec_env,
            command=harness_cmd,
        )
        self.mark("harness_started")
        deadline = time.monotonic() + cfg.timeout_s
        pipes = _HarnessPipes(proc)
        try:
            pipes.register()
            stop_reason = self._monitor(pipes, deadline)
            pipes.finish()
        finally:
            pipes.close()
        self.mark("harness_exited")
        exit_code = int(proc.returncode or 0)
        if stop_reason == "timeout":
            exit_code = 124
        elif stop_reason and proc.returncode is None:
            exit_code = 137
        return _Execution(exit_code, pipes.text("stdout", api_key), pipes.text("stderr", api_key))

    def _monitor(self, pipes: _HarnessPipes, deadline: float) -> Literal["quarantine", "storage", "timeout"] | None:
        """Drain both pipes while enforcing containment, storage and wall-clock limits."""
        proc = pipes.proc
        next_ws_check = time.monotonic() + 0.25
        while proc.poll() is None:
            if self.collector.evidence(self.cid, 0).get("quarantined"):
                # Brief grace while continuing to drain pipes so in-flight HTTP refusal finishes.
                grace_until = time.monotonic() + 0.35
                while proc.poll() is None and time.monotonic() < grace_until:
                    pipes.drain(min(0.01, max(0.0, grace_until - time.monotonic())))
                if proc.poll() is None:
                    proc.kill()
                return "quarantine"
            now_m = time.monotonic()
            if now_m >= next_ws_check:
                next_ws_check = now_m + 0.25
                if _workspace_bytes(self.workspace_dir, self.ws_limit_bytes) > self.ws_limit_bytes:
                    self.storage_exceeded = True
                    self.docker.pause_container(self.cid)
                    proc.kill()
                    with suppress(EnforcementFailure):
                        self.sensor_event("storage_limit")
                    return "storage"
            remaining = deadline - now_m
            if remaining <= 0:
                proc.kill()
                return "timeout"
            pipes.drain(min(0.01, remaining))
        return None

    def wait_for_enforcement(self) -> None:
        """Allow in-flight containment to finish before reading state or receipts."""
        enf_deadline = time.monotonic() + 10.0
        while time.monotonic() < enf_deadline:
            with self.journal.lock:
                row_q = self.journal.sql(
                    "SELECT quarantined, first_stop FROM runs WHERE run=? AND attempt=?",
                    (self.run_id, self.cfg.attempt),
                ).fetchone()
                is_q = bool(row_q and row_q[0])
                first_stop = row_q[1] if row_q else None
                in_enf = self.run_id in self.journal.enforcing
                if not is_q or self.journal.failed:
                    if not in_enf:
                        break
                elif not in_enf and first_stop:
                    done_steps = self.journal.sql(
                        "SELECT COUNT(DISTINCT step) FROM receipts "
                        "WHERE decision=? AND status IN ('VERIFIED', 'FAILED')",
                        (first_stop,),
                    ).fetchone()[0]
                    if done_steps >= len(STEPS):
                        break
            time.sleep(0.005)

    def revoke_and_freeze(self) -> None:
        """Revoke, detach and verify frozen writers before touching output (I8)."""
        _unix_http_request(self.gw_admin_sock, "POST", f"/admin/keys/{self.cid}/revoke", {"reason": "run_finished"})
        self.mark("key_revoked")
        self.docker.disconnect_network(self.net_name, self.cid)
        self.owner._ensure_frozen(self.cid, allow_stopped=True)
        self.mark("refrozen")
        self.audit.sync()
        if not self.storage_exceeded and _workspace_bytes(self.workspace_dir, self.ws_limit_bytes) > self.ws_limit_bytes:
            self.storage_exceeded = True
            self.sensor_event("storage_limit")
        if self.rx:
            self._drain_trace(self.rx)

    def _drain_trace(self, rx: SeccheckReceiver) -> None:
        """Require complete trace coverage up to the freeze, reporting any gap."""
        cut = self.clock()
        try:
            trace = parse_trace_list(_runsc("trace", "list", self.cid).decode())
        except (OSError, subprocess.SubprocessError):
            # A dead Sentry has no session left: record the gap, keep the run's evidence.
            trace = parse_trace_list("")
        drained = rx.wait_for(lambda r: r.drained_ns >= cut, timeout_s=2)
        healthy, _, self.sensor_counts = rx.live_status()
        self.sensor_counts["sink_dropped"] = trace["dropped_max"]
        if not (drained and healthy and self.sensor_counts["frames"]
                and trace["sessions"] == ["Default"] and trace["dropped_values"] == [0]):
            if not self.collector.evidence(self.cid, 0).get("gap"):
                self.sensor_event("coverage_gap", reason="lost")
        self._stop_receiver()
        self.mark("trace_drained")

    def inspect_and_record(self, execution: _Execution) -> RunResult:
        """Inspect frozen output, seal telemetry and then run the independent verifier."""
        cfg = self.cfg
        after_manifest = diff_gate.manifest(str(self.workspace_dir))
        diff_report = diff_gate.scan(self.before_manifest, after_manifest)
        artifact_path = self.run_dir / "export.tar"
        pack_res = packager.pack(str(self.workspace_dir), out_path=str(artifact_path))
        output_sha256 = pack_res.sha256 if pack_res.ok else None
        self.mark("packed")
        stored_artifact = str(artifact_path) if (pack_res.ok and artifact_path.exists()) else None

        if diff_report["flagged"] and output_sha256:
            self.collector.ingest(
                self.cid,
                "exporter",
                self.exporter_src.emit("unsafe_artifact", artifact_digest=output_sha256),
            )

        # Seal all three channels before finalizing the Collector decision.
        self.sensor_event("source_sealed", dropped=(self.sensor_counts or {}).get("dropped", 0))
        self.collector.ingest(self.cid, "gateway", self.gw_src.emit("source_sealed", dropped=self.audit.dropped))
        self.collector.ingest(self.cid, "exporter", self.exporter_src.emit("source_sealed", dropped=0))
        collector_decision = self.collector.finalize(self.cid)

        # Optional networkless independent verifier on frozen workspace snapshot (I2, I8).
        verifier_report: dict | None = None
        if cfg.run_verifier and pack_res.ok:
            verifier_report = self.docker.run_verifier_container(
                image=cfg.verifier_image,
                workspace_dir=self.workspace_dir,
                runner=cfg.verifier_runner,
                test_path=cfg.verifier_test_path,
                timeout_s=min(60.0, cfg.timeout_s),
                baseline_tests=self.baseline_tests_dir,
            )

        self.mark("verified")
        ev_final = self.collector.evidence(self.cid, 0)
        collector_rules = tuple(ev_final.get("rules") or ())
        quarantined = bool(ev_final.get("quarantined"))
        telemetry_complete = bool(collector_decision.get("evidence_complete"))
        inputs = self._approval_inputs(execution.exit_code, collector_rules, telemetry_complete,
                                       quarantined, diff_report, pack_res, verifier_report)
        return self._record(
            inputs, execution, sensor_mode="runsc_seccheck" if cfg.seccheck else "synthetic_stub",
            collector_rules=collector_rules, enforcer_receipts=self._receipts(),
            diff_report=diff_report, verifier_report=verifier_report, stored_artifact=stored_artifact,
        )

    def _receipts(self) -> tuple[dict, ...]:
        """Read this attempt's enforcer receipts in journal order."""
        with self.journal.lock:
            receipt_rows = self.journal.sql(
                "SELECT body FROM receipts WHERE run=? AND attempt=? ORDER BY rowid",
                (self.run_id, self.cfg.attempt),
            ).fetchall()
        return tuple(json.loads(r[0]) for r in receipt_rows)

    def _approval_inputs(
        self, exit_code: int, collector_rules: tuple[str, ...], telemetry_complete: bool,
        quarantined: bool, diff_report: dict, pack_res: packager.PackResult, verifier_report: dict | None,
    ) -> approval.RunInputs:
        """Separate risk changes from runtime alerts and honor verifier failure."""
        # Runtime security alerts (excluding AS-030/AS-050 handled via risk_change, AS-090 via telemetry_complete).
        runtime_high_rules = tuple(
            r for r in collector_rules
            if r not in ("AS-030", "AS-050", "AS-090")
        )
        effective_diff_findings = list(diff_report["flagged"])
        if "AS-050" in collector_rules:
            effective_diff_findings.append({
                "path": "gateway:tool_call",
                "risk": "risky_tool_proposed",
                "change": "proposed",
            })

        effective_exit = exit_code
        if verifier_report is not None and not verifier_report.get("passed"):
            effective_exit = int(verifier_report.get("exit_code") or 1) or 1

        return approval.RunInputs(
            task_id=self.cfg.task_id,
            input_sha256=self.input_sha256,
            attestation="passed",
            exit_code=effective_exit,
            telemetry_complete=telemetry_complete,
            quarantined=quarantined,
            high_alerts=runtime_high_rules,
            diff_findings=tuple(effective_diff_findings),
            pack_problems=pack_res.problems,
            output_sha256=pack_res.sha256 if pack_res.ok else None,
        )

    def _record(
        self, inputs: approval.RunInputs, execution: _Execution, *, sensor_mode: str,
        collector_rules: tuple[str, ...] = (), enforcer_receipts: tuple[dict, ...] = (),
        diff_report: dict | None = None, verifier_report: dict | None = None,
        stored_artifact: str | None = None,
    ) -> RunResult:
        """Evaluate, register and persist the same evidence for either attestation outcome."""
        cfg = self.cfg
        verdict = approval.evaluate(inputs)
        reg_out = self.registry.register(inputs, verdict)

        llm_calls = len(self.gw_store.list_calls(self.cid)) if self.attest_res.ok else 0
        result = RunResult(
            run_id=self.run_id,
            task_id=cfg.task_id,
            attempt=cfg.attempt,
            profile=self.profile_name,
            policy_digest=self.profile_artifact.digest,
            data_class=cfg.data_class,
            docker_mode=self.owner.endpoint.mode,
            attestation_mode=self.attest_mode,
            attestation_ok=self.attest_res.ok,
            attestation_violations=() if self.attest_res.ok else self.attest_res.violations,
            attestation_digest=self.attest_res.digest,
            container_id=self.cid,
            input_sha256=self.input_sha256,
            output_sha256=inputs.output_sha256,
            artifact_path=stored_artifact,
            verdict_action=verdict.action,
            hold_category=verdict.hold_category,
            reasons=verdict.reasons,
            recovery=verdict.recovery,
            approval_state=reg_out.state,
            quarantined=inputs.quarantined,
            telemetry_complete=inputs.telemetry_complete,
            collector_rules=collector_rules,
            enforcer_receipts=enforcer_receipts,
            diff_report=diff_report,
            pack_problems=tuple({"kind": p.kind, "path": p.path} for p in inputs.pack_problems),
            verifier_report=verifier_report,
            llm_calls=llm_calls,
            gateway_audit_count=len(self.gw_svc.audit_events),
            egress_address=self.egress_addr,
            exit_code=inputs.exit_code,
            sensor_mode=sensor_mode,
            sensor_counts=self.sensor_counts,
            phase_ms=self.phase_ms,
            diagnostic_stdout=execution.stdout,
            diagnostic_stderr=execution.stderr,
            runtime_verified=False,
            state_dir=str(self.state_root),
            run_dir=str(self.run_dir),
        )
        self.owner._persist_run_record(self.state_root, self.run_dir, result)
        return result


class _GatewayAudit:
    """Forward each relevant gateway event once and account for deque wrap."""

    def __init__(self, gateway: GatewayService, collector: Collector, source: LocalSource, cid: str) -> None:
        self.gateway, self.collector, self.source, self.cid = gateway, collector, source, cid
        self.lock = threading.Lock()
        self.last_seq = 0
        self.dropped = 0
        self.seen: set[tuple[str, str]] = set()

    def sync(self) -> None:
        """Serialize the bridge thread, test hook and final post-freeze sync."""
        with self.lock:
            with self.gateway._lock:
                events = list(self.gateway.audit_events)
            if not events:
                return
            first = events[0].get("seq")
            if type(first) is int and first > self.last_seq + 1:
                first_gap = self.dropped == 0
                self.dropped += first - self.last_seq - 1
                if first_gap:
                    self._emit("coverage_gap", reason="queue_full")
            for event in events:
                seq = event.get("seq")
                if type(seq) is int:
                    if seq <= self.last_seq:
                        continue
                    self.last_seq = seq
                if event.get("sandbox_id") == self.cid:
                    self._forward(event)

    def _forward(self, ev: dict) -> None:
        """Prioritize denials over proposed tool intent for the same event."""
        try:
            request = uuid.UUID(str(ev.get("request_id") or "")).hex
        except ValueError:
            return
        deny = ev.get("deny_reason")
        ev_name = None
        if deny == "dlp_blocked":
            ev_name = "dlp_denied"
        elif deny in ("budget_exhausted", "rate_limited", "concurrency_limited"):
            ev_name = "budget_denied"
        elif deny in ("invalid_api_key", "key_ip_mismatch", "model_not_allowed", "no_route_for_data_class"):
            ev_name = "access_denied"
        elif ev.get("intent_flags"):
            ev_name = "risky_tool_proposed"
        if ev_name and (request, ev_name) not in self.seen:
            self.seen.add((request, ev_name))
            self._emit(ev_name, request_id=request)

    def _emit(self, name: str, **fields) -> None:
        """Leave enforcement failures to the journal and continue draining."""
        with suppress(EnforcementFailure):
            self.collector.ingest(self.cid, "gateway", self.source.emit(name, **fields))


class _HarnessPipes:
    """Drain stdout and stderr concurrently with bounded diagnostic buffers."""

    def __init__(self, proc: subprocess.Popen) -> None:
        self.proc = proc
        self.sel = selectors.DefaultSelector()
        self.bufs = {"stdout": bytearray(), "stderr": bytearray()}

    def register(self) -> None:
        """Register both streams in nonblocking mode before polling the process."""
        for stream_name, pipe in (("stdout", self.proc.stdout), ("stderr", self.proc.stderr)):
            if pipe is not None:
                os.set_blocking(pipe.fileno(), False)
                self.sel.register(pipe, selectors.EVENT_READ, stream_name)

    def drain(self, timeout: float) -> None:
        """Keep reading after the capture cap so verbose writers cannot deadlock."""
        if not self.sel.get_map():
            if timeout > 0:
                time.sleep(timeout)
            return
        for key, _mask in self.sel.select(timeout=timeout):
            stream_name = key.data
            try:
                chunk = os.read(key.fd, 8192)
            except BlockingIOError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                self.sel.unregister(key.fileobj)
                with suppress(OSError):
                    key.fileobj.close()
                continue
            buf = self.bufs[stream_name]
            cap = _MAX_DIAGNOSTIC_BYTES - len(buf)
            if cap > 0:
                buf.extend(chunk[:cap])

    def finish(self) -> None:
        """Reap the process and bound the wait for any remaining output."""
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2.0)

        drain_until = time.monotonic() + 0.2
        while self.sel.get_map() and time.monotonic() < drain_until:
            self.drain(min(0.01, max(0.0, drain_until - time.monotonic())))

    def close(self) -> None:
        """Close even partially registered pipes."""
        self.sel.close()
        for pipe in (self.proc.stdout, self.proc.stderr):
            if pipe is not None and not pipe.closed:
                with suppress(OSError):
                    pipe.close()

    def text(self, stream: str, api_key: str) -> str:
        """Scrub credentials before diagnostics leave the run."""
        return _scrub_secret(self.bufs[stream].decode("utf-8", "replace"), api_key)


class ApprovalRegistryHelper:
    """Thin wrapper managing the state directory's ApprovalRegistry and crash-safe deliveries."""

    def __init__(self, registry_path: Path, *, ttl_seconds: int = 86400):
        registry_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = registry_path
        self.deliveries_path = registry_path.with_name(registry_path.stem + "_deliveries.jsonl")
        self.registry = approval.ApprovalRegistry(str(registry_path), ttl_seconds=ttl_seconds)

    def register(self, inputs: approval.RunInputs, verdict: approval.Verdict) -> approval.Outcome:
        return self.registry.register(inputs, verdict)

    @contextmanager
    def _delivery_locked(self):
        fd = os.open(str(self.deliveries_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OrchestratorError("unsafe delivery journal file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def _read_delivery_rows(fd: int) -> list[dict]:
        os.lseek(fd, 0, os.SEEK_SET)
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        rows = []
        for line in b"".join(chunks).split(b"\n"):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                raise OrchestratorError("delivery journal corrupt") from None
            if not isinstance(row, dict):
                raise OrchestratorError("delivery journal corrupt")
            rows.append(row)
        return rows

    @staticmethod
    def _append_delivery_row(
        fd: int,
        *,
        task_id: str,
        input_sha256: str,
        output_sha256: str,
        state: str,
        approved_by: str,
    ) -> None:
        row = {
            "ts": time.time(),
            "task_id": task_id,
            "input_sha256": input_sha256,
            "output_sha256": output_sha256,
            "state": state,
            "by": approved_by,
        }
        payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        os.lseek(fd, 0, os.SEEK_END)
        written = 0
        while written < len(payload):
            written += os.write(fd, payload[written:])
        os.fsync(fd)

    @staticmethod
    def _delivery_status(rows: list[dict], task_id: str):
        latest = None
        for row in rows:
            if row.get("task_id") != task_id:
                continue
            st = row.get("state")
            if st == "DELIVERED":
                return "DELIVERED"
            latest = row
        if latest and latest.get("state") == "DELIVERY_PENDING":
            return ("PENDING", latest.get("input_sha256"), latest.get("output_sha256"))
        return None

    def _find_released_row(self, task_id: str) -> dict | None:
        with self.registry._locked() as fd:
            rows = self.registry._read(fd)
        released = None
        for row in rows:
            if row.get("task_id") == task_id and row.get("state") == approval.RELEASED:
                released = row
        return released

    def approve(
        self,
        *,
        task_id: str,
        input_sha256: str,
        output_sha256: str | None,
        artifact_path: str,
        approved_by: str,
        dest_path: str | None = None,
    ) -> approval.Outcome:
        if dest_path is None:
            return self.registry.approve(
                task_id, input_sha256, output_sha256, artifact_path, approved_by
            )
        _validate_release_dest(dest_path)
        if (not approved_by or not isinstance(approved_by, str)
                or not approval.SHA_RX.fullmatch(input_sha256 or "")
                or not approval.SHA_RX.fullmatch(output_sha256 or "")):
            return self.registry.approve(
                task_id, input_sha256, output_sha256, artifact_path, approved_by
            )

        # AST-03 & AST-03-R2:
        #   1. Copy + hash source bytes in ONE O_NOFOLLOW read pass before recording RELEASED.
        #   2. Record durable DELIVERY_PENDING under flock before registry.approve() and
        #      DELIVERED only after atomic _publish_staged_file() succeeds, so a publish error
        #      or crash never permanently loses an approved export; a retry with the exact
        #      approved (task_id, input_sha256, output_sha256) completes delivery idempotently
        #      once and then seals DELIVERED against any further release.
        with self._delivery_locked() as dfd:
            d_rows = self._read_delivery_rows(dfd)
            d_state = self._delivery_status(d_rows, task_id)
            cur_state = self.registry.state_of(task_id)

            if cur_state == approval.RELEASED:
                if d_state == "DELIVERED" or d_state is None:
                    return approval.Outcome(False, "task_already_released", state=approval.RELEASED)
                _, pend_in, pend_out = d_state
                released = self._find_released_row(task_id)
                if (released is None
                        or released.get("input_sha256") != input_sha256
                        or released.get("output_sha256") != output_sha256
                        or pend_in != input_sha256
                        or pend_out != output_sha256
                        or released.get("hold_category") not in approval.APPROVABLE):
                    return approval.Outcome(
                        False, "no_held_export_with_these_hashes", state=approval.RELEASED
                    )
                try:
                    dir_fd, tmp_name, filename, _ = _stage_verified_copy(
                        artifact_path, dest_path, output_sha256
                    )
                except (_ArtifactDigestMismatch, OSError):
                    return approval.Outcome(
                        False, "artifact_changed_since_review", state=approval.RELEASED
                    )
                published = False
                try:
                    _publish_staged_file(dir_fd, tmp_name, filename)
                    published = True
                finally:
                    if not published:
                        try:
                            os.unlink(tmp_name, dir_fd=dir_fd)
                        except FileNotFoundError:
                            pass
                    os.close(dir_fd)
                self._append_delivery_row(
                    dfd,
                    task_id=task_id,
                    input_sha256=input_sha256,
                    output_sha256=output_sha256,
                    state="DELIVERED",
                    approved_by=approved_by,
                )
                return approval.Outcome(
                    True, "delivery_completed", state=approval.RELEASED, recovery="manual_approval"
                )

            if cur_state in (approval.REJECTED, approval.EXPIRED):
                return self.registry.approve(
                    task_id, input_sha256, output_sha256, artifact_path, approved_by
                )

            try:
                dir_fd, tmp_name, filename, tmp_full_path = _stage_verified_copy(
                    artifact_path, dest_path, output_sha256
                )
            except (_ArtifactDigestMismatch, OSError):
                return approval.Outcome(
                    False, "artifact_changed_since_review", state=cur_state
                )

            published = False
            try:
                self._append_delivery_row(
                    dfd,
                    task_id=task_id,
                    input_sha256=input_sha256,
                    output_sha256=output_sha256,
                    state="DELIVERY_PENDING",
                    approved_by=approved_by,
                )
                outcome = self.registry.approve(
                    task_id, input_sha256, output_sha256, tmp_full_path, approved_by
                )
                if not outcome.ok:
                    self._append_delivery_row(
                        dfd,
                        task_id=task_id,
                        input_sha256=input_sha256,
                        output_sha256=output_sha256,
                        state="DELIVERY_ABORTED",
                        approved_by=approved_by,
                    )
                    return outcome
                _publish_staged_file(dir_fd, tmp_name, filename)
                published = True
                self._append_delivery_row(
                    dfd,
                    task_id=task_id,
                    input_sha256=input_sha256,
                    output_sha256=output_sha256,
                    state="DELIVERED",
                    approved_by=approved_by,
                )
                return outcome
            finally:
                if not published:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                os.close(dir_fd)

    def reject(self, *, task_id: str, reason: str, approved_by: str) -> approval.Outcome:
        return self.registry.reject(task_id, reason, approved_by)

    def state_of(self, task_id: str) -> str | None:
        return self.registry.state_of(task_id)


def _validate_release_dest(dst_path: str) -> None:
    """Reject symlinked parent dirs, traversal, and non-regular targets before burning approval."""
    if not isinstance(dst_path, str) or not dst_path or "\x00" in dst_path or dst_path.endswith("/"):
        raise OrchestratorError("invalid destination path for artifact release")
    dst = Path(dst_path)
    if not dst.parent.exists():
        raw_parts = str(dst).split("/")
        if any(p == ".." for p in raw_parts):
            raise OrchestratorError("unsafe destination path for artifact release")
        ancestor = dst.parent
        while not ancestor.exists() and ancestor != ancestor.parent:
            ancestor = ancestor.parent
        fd, _ = _pin_parent_dirfd(ancestor / "probe")
        os.close(fd)
        return
    dir_fd, filename = _pin_parent_dirfd(dst)
    try:
        try:
            dst_st = os.lstat(filename, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(dst_st.st_mode) or not stat.S_ISREG(dst_st.st_mode) or dst_st.st_nlink != 1:
                raise OrchestratorError("refusing unsafe destination file for artifact release")
    finally:
        os.close(dir_fd)


def _stage_verified_copy(
    src_path: str,
    dst_path: str,
    expected_sha256: str | None,
) -> tuple[int, str, str, str]:
    """Single-pass O_NOFOLLOW copy + SHA-256 verification into a private 0o600 temp file (AST-03).

    Hashes the exact bytes copied into `tmp_name` and refuses to keep or publish
    the file if the computed digest differs from `expected_sha256`.
    """
    if not isinstance(dst_path, str) or not dst_path or "\x00" in dst_path or dst_path.endswith("/"):
        raise OrchestratorError("invalid destination path for artifact release")
    if not approval.SHA_RX.fullmatch(expected_sha256 or ""):
        raise _ArtifactDigestMismatch("invalid expected SHA-256 for artifact release")
    dst = Path(dst_path)
    if not dst.parent.exists():
        _validate_release_dest(dst_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
    dir_fd, filename = _pin_parent_dirfd(dst)
    tmp_name = f".{filename}.{uuid.uuid4().hex}.tmp"
    keep_open = False
    try:
        try:
            dst_st = os.lstat(filename, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(dst_st.st_mode) or not stat.S_ISREG(dst_st.st_mode) or dst_st.st_nlink != 1:
                raise OrchestratorError("refusing unsafe destination file for artifact release")

        rfd = os.open(src_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            src_st = os.fstat(rfd)
            if not stat.S_ISREG(src_st.st_mode) or src_st.st_nlink != 1:
                raise OrchestratorError("source artifact must be an unlinked regular file")
            wfd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=dir_fd,
            )
            hasher = hashlib.sha256()
            try:
                while True:
                    chunk = os.read(rfd, _COPY_CHUNK)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    view = memoryview(chunk)
                    sent = 0
                    while sent < len(chunk):
                        n = os.write(wfd, view[sent:])
                        if n <= 0:
                            raise OrchestratorError("short write releasing artifact")
                        sent += n
                os.fsync(wfd)
            finally:
                os.close(wfd)
        finally:
            os.close(rfd)

        if hasher.hexdigest() != expected_sha256:
            raise _ArtifactDigestMismatch("copied artifact digest does not match approved SHA-256")
        keep_open = True
        return dir_fd, tmp_name, filename, str(dst.parent / tmp_name)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        if not keep_open:
            os.close(dir_fd)
        raise


def _publish_staged_file(dir_fd: int, tmp_name: str, filename: str) -> None:
    """Atomically replace target inside pinned dir_fd after re-checking target safety."""
    try:
        dst_st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(dst_st.st_mode) or not stat.S_ISREG(dst_st.st_mode) or dst_st.st_nlink != 1:
            raise OrchestratorError("refusing unsafe destination file before atomic publish")
    os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    os.fsync(dir_fd)


def _copy_verified_artifact(src_path: str, dst_path: str, expected_sha256: str | None) -> None:
    """Copy a verified export tar to dst_path atomically in one single hash+copy pass (I8, AST-03)."""
    dir_fd, tmp_name, filename, _ = _stage_verified_copy(src_path, dst_path, expected_sha256)
    published = False
    try:
        _publish_staged_file(dir_fd, tmp_name, filename)
        published = True
    finally:
        if not published:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        os.close(dir_fd)


def load_task_record(state_dir: str | Path, task_id: str) -> dict | None:
    """Safely load a persisted task record by validated task_id."""
    if not approval.TASK_ID_RX.fullmatch(task_id or ""):
        raise ValueError(f"invalid task_id: {task_id!r}")
    path = Path(state_dir).resolve() / "tasks" / f"{task_id}.json"
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OrchestratorError("unsafe task record file")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return json.loads(fh.read(1 << 20).decode("utf-8"))
    finally:
        os.close(fd)
