"""Read the seccomp filter JSON that ships with each Firecracker release
(seccomp-filter-<version>-<arch>.json) and check observed calls against it."""

from __future__ import annotations

import json
from pathlib import Path

from .trace import Event


def load(path: str | Path) -> dict[str, list[str]]:
    """Return {thread kind: sorted distinct syscall names it may call}.
    Thread kinds in Firecracker's file are vmm, api and vcpu. A syscall that
    appears in several rules (ioctl with different argument checks) counts once.
    """
    data = json.loads(Path(path).read_text())
    return {kind: sorted({rule["syscall"] for rule in spec.get("filter", [])}) for kind, spec in data.items()}


def argument_checked(path: str | Path) -> dict[str, list[str]]:
    """Syscalls allowed only with certain arguments (for example only some
    ioctl request numbers)."""
    data = json.loads(Path(path).read_text())
    out = {}
    for kind, spec in data.items():
        out[kind] = sorted({r["syscall"] for r in spec.get("filter", []) if r.get("args")})
    return out


def after_install(events: list[Event]) -> list[Event]:
    """Events each thread made after its own successful seccomp() call.
    Firecracker installs a filter per thread, so the cut is per thread."""
    installed: set[int] = set()
    out = []
    for e in events:
        if e.tid in installed:
            out.append(e)
        if e.name == "seccomp" and e.ret == "0":
            installed.add(e.tid)
    return out
