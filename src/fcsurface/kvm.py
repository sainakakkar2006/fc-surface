"""Pick the KVM ioctls out of a trace and group them by the object they act on."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from .trace import Event

_IOCTL = re.compile(r"^\s*\d+(?:<(?P<path>.*?)>)?,\s*(?P<req>[^,]+)")
# -yy adds the device number to device files: /dev/kvm<char 10:232>
_DEVNUM = re.compile(r"<(?:char|block) \d+:\d+>$")


@dataclass(frozen=True)
class KvmCall:
    target: str  # system, vm, vcpu, device
    request: str


def classify(path: str) -> str | None:
    """Map a -yy fd decoration to the KVM object it belongs to."""
    path = _DEVNUM.sub("", path)
    if path == "/dev/kvm":
        return "system"
    if not path.startswith("anon_inode:kvm"):
        return None
    kind = path[len("anon_inode:") :]
    if kind == "kvm-vm":
        return "vm"
    if kind.startswith("kvm-vcpu"):
        return "vcpu"
    return "device"


def kvm_calls(events: list[Event]) -> list[KvmCall]:
    calls = []
    for e in events:
        if e.name != "ioctl":
            continue
        m = _IOCTL.match(e.args)
        if not m or not m.group("path"):
            continue
        target = classify(m.group("path"))
        if target is None:
            continue
        calls.append(KvmCall(target, m.group("req").strip()))
    return calls


def summarize(calls: list[KvmCall]) -> dict[str, Counter]:
    """Return {target: Counter(request -> count)}."""
    out: dict[str, Counter] = {}
    for c in calls:
        out.setdefault(c.target, Counter())[c.request] += 1
    return out
