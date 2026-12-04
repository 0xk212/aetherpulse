"""Target resolution and isolation.

AetherPulse observes a target through the target's own Linux namespaces.
That gives container-grade isolation without requiring Docker or Podman on
the machine, and without the overhead of a traffic tap.

Supported target specs
----------------------
``local``          observe the current host namespace
``pid:<n>``        observe the namespaces of an existing process
``docker:<name>``  resolve a container through the docker CLI (if present)
``podman:<name>``  resolve a container through the podman CLI (if present)
``ns:<path>``      use an explicit ``/proc/<pid>/net`` style path
``auto``           discover every foreign network namespace on the host
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(slots=True)
class Target:
    """A resolved observation target."""

    kind: str
    name: str
    pid: int | None = None
    net_root: Path = field(default_factory=lambda: Path("/proc/net"))
    proc_root: Path = field(default_factory=lambda: Path("/proc"))
    container_id: str | None = None
    runtime: str | None = None
    host: str = "localhost"
    labels: dict[str, str] = field(default_factory=dict)

    @property
    def isolated(self) -> bool:
        return self.kind not in {"host", "local"}

    def describe(self) -> str:
        bits = [f"{self.kind}:{self.name}"]
        if self.pid is not None:
            bits.append(f"pid={self.pid}")
        if self.runtime:
            bits.append(f"runtime={self.runtime}")
        if self.container_id:
            bits.append(f"id={self.container_id[:12]}")
        return " ".join(bits)


class TargetError(RuntimeError):
    """Raised when a target spec cannot be resolved."""


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _run(cmd: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)
    return proc.returncode, proc.stdout, proc.stderr


def _host_net_ns() -> str | None:
    try:
        return os.readlink("/proc/self/ns/net")
    except OSError:
        return None


def _read_cgroup_container_id(pid: int) -> str | None:
    """Best-effort container id extraction from cgroup paths."""
    for candidate in (
        Path(f"/proc/{pid}/cgroup"),
        Path(f"/proc/{pid}/mountinfo"),
    ):
        try:
            text = candidate.read_text(errors="replace")
        except OSError:
            continue
        for marker in ("docker-", "crio-", "containerd-", "libpod-"):
            idx = text.find(marker)
            if idx >= 0:
                tail = text[idx + len(marker):]
                ident = ""
                for ch in tail:
                    if ch.isalnum():
                        ident += ch
                    else:
                        break
                if len(ident) >= 12:
                    return ident
    return None


def discover_namespace_targets(include_host: bool = False) -> list[Target]:
    """Find processes living in a network namespace other than the host's.

    This is how AetherPulse sees containers on systems without a container
    runtime installed: the kernel already isolates them for us.
    """
    targets: list[Target] = []
    host_ns = _host_net_ns()
    seen: set[str] = set()
    try:
        proc_entries = list(Path("/proc").iterdir())
    except OSError:
        return targets

    for entry in proc_entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            ns = os.readlink(f"/proc/{pid}/ns/net")
        except OSError:
            continue
        if host_ns and ns == host_ns and not include_host:
            continue
        if ns in seen:
            continue
        seen.add(ns)
        cid = _read_cgroup_container_id(pid)
        try:
            cmdline = (Path(f"/proc/{pid}/cmdline").read_bytes() or b"").replace(b"\x00", b" ").strip()
            cmd = cmdline.decode(errors="replace")[:120]
        except OSError:
            cmd = ""
        targets.append(
            Target(
                kind="ns",
                name=f"ns-{ns.rsplit('/', 1)[-1]}",
                pid=pid,
                net_root=Path(f"/proc/{pid}/net"),
                proc_root=Path("/proc"),
                container_id=cid,
                runtime="linux-namespace",
                labels={"cmdline": cmd} if cmd else {},
            )
        )
    return targets


def _resolve_runtime_container(runtime: str, name: str) -> Target:
    binary = shutil.which(runtime)
    if not binary:
        raise TargetError(
            f"{runtime} CLI not found - the host has no container runtime. "
            "Use 'pid:<n>' or 'auto' to observe namespaces directly."
        )
    code, out, err = _run([binary, "inspect", "-f", "{{json .}}", name])
    if code != 0:
        raise TargetError(f"{runtime} inspect failed for {name!r}: {err.strip() or out.strip()}")
    try:
        info = json.loads(out.strip().splitlines()[0])
    except (json.JSONDecodeError, IndexError) as exc:
        raise TargetError(f"could not parse {runtime} inspect output: {exc}") from exc

    state = info.get("State", {}) if isinstance(info, dict) else {}
    pid = state.get("Pid") or 0
    if not pid:
        raise TargetError(f"{runtime} container {name!r} is not running")
    cid = info.get("Id") or info.get("ID") or ""
    labels = info.get("Config", {}).get("Labels", {}) if isinstance(info, dict) else {}
    return Target(
        kind=runtime,
        name=name,
        pid=int(pid),
        net_root=Path(f"/proc/{pid}/net"),
        container_id=cid or None,
        runtime=runtime,
        labels={str(k): str(v) for k, v in (labels or {}).items()},
    )


def resolve_target(spec: str, *, include_host_network: bool = True) -> list[Target]:
    """Resolve a target specification into concrete targets."""
    spec = (spec or "local").strip()
    if spec in {"local", "host"}:
        return [Target(kind="host", name="localhost", pid=os.getpid(),
                       net_root=Path("/proc/net"), proc_root=Path("/proc"))]
    if spec == "auto":
        found = discover_namespace_targets(include_host=include_host_network)
        if include_host_network:
            found.insert(0, Target(kind="host", name="localhost", pid=os.getpid(),
                                   net_root=Path("/proc/net"), proc_root=Path("/proc")))
        if not found:
            raise TargetError("no foreign network namespaces found on this host")
        return found
    if ":" in spec:
        prefix, _, value = spec.partition(":")
        prefix = prefix.lower()
        if prefix in {"docker", "podman"}:
            return [_resolve_runtime_container(prefix, value)]
        if prefix == "pid":
            try:
                pid = int(value)
            except ValueError as exc:
                raise TargetError(f"invalid pid in target spec: {value!r}") from exc
            if not Path(f"/proc/{pid}").exists():
                raise TargetError(f"process {pid} does not exist")
            return [Target(kind="ns", name=f"pid-{pid}", pid=pid,
                           net_root=Path(f"/proc/{pid}/net"),
                           container_id=_read_cgroup_container_id(pid),
                           runtime="linux-namespace")]
        if prefix == "ns":
            path = Path(value)
            if not path.exists():
                raise TargetError(f"namespace path does not exist: {path}")
            return [Target(kind="ns", name=path.name, net_root=path)]
    raise TargetError(f"unrecognised target spec: {spec!r}")


def available_targets() -> Iterable[Target]:
    """Enumerate what this host can offer."""
    yield Target(kind="host", name="localhost", pid=os.getpid(),
                 net_root=Path("/proc/net"), proc_root=Path("/proc"))
    for runtime in ("docker", "podman"):
        binary = shutil.which(runtime)
        if not binary:
            continue
        code, out, _ = _run([binary, "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.State}}"])
        if code != 0:
            continue
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                yield Target(kind=runtime, name=parts[1].strip(),
                             container_id=parts[0].strip(), runtime=runtime)
    yield from discover_namespace_targets()
