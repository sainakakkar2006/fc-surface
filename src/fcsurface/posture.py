"""Read what a running process is locked into: user, capabilities, seccomp,
namespaces and root folder. Works on any PID, so the Firecracker VMM and the
container's process can be compared with the same code.
"""

from __future__ import annotations

import os
from pathlib import Path

NAMESPACES = ("cgroup", "ipc", "mnt", "net", "pid", "user", "uts")
STATUS_KEYS = ("Uid", "Gid", "CapEff", "CapPrm", "CapBnd", "NoNewPrivs", "Seccomp", "Seccomp_filters")

SECCOMP_MODES = {"0": "off", "1": "strict", "2": "filter"}


def _status(proc: Path) -> dict[str, str]:
    out = {}
    for line in (proc / "status").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in STATUS_KEYS:
            out[key] = value.strip()
    return out


def _link(path: Path) -> str | None:
    try:
        return os.readlink(path)
    except OSError:
        return None


def collect(pid: int, proc_root: str = "/proc") -> dict:
    """Snapshot one process. The caller needs to be root to read another
    user's namespaces and root link."""
    root = Path(proc_root)
    proc = root / str(pid)
    host = root / "1"
    threads = {}
    task_dir = proc / "task"
    if task_dir.is_dir():
        for task in sorted(task_dir.iterdir(), key=lambda p: int(p.name)):
            try:
                threads[task.name] = (task / "comm").read_text().strip()
            except OSError:
                pass
    try:
        root_entries = sorted(os.listdir(proc / "root"))
    except OSError:
        root_entries = None
    return {
        "pid": pid,
        "comm": (proc / "comm").read_text().strip(),
        "status": _status(proc),
        "root": _link(proc / "root"),
        "root_entries": root_entries,
        "namespaces": {ns: _link(proc / "ns" / ns) for ns in NAMESPACES},
        "host_namespaces": {ns: _link(host / "ns" / ns) for ns in NAMESPACES},
        "threads": threads,
    }


def cap_count(hex_mask: str) -> int:
    return bin(int(hex_mask, 16)).count("1")


def describe(snap: dict) -> dict[str, str]:
    """Turn a snapshot into short, readable rows for the report."""
    st = snap["status"]
    uid = st.get("Uid", "?").split()[0]
    rows = {
        "User id": f"{uid} ({'root' if uid == '0' else 'not root'})",
        "Effective capabilities": str(cap_count(st["CapEff"])) if "CapEff" in st else "?",
        "No new privileges": {"1": "yes", "0": "no"}.get(st.get("NoNewPrivs", ""), "?"),
        "Seccomp": SECCOMP_MODES.get(st.get("Seccomp", ""), "?"),
    }
    if st.get("Seccomp_filters"):
        rows["Seccomp"] += f" ({st['Seccomp_filters']} filters)"
    own, host = snap["namespaces"], snap["host_namespaces"]
    separate = [ns for ns in NAMESPACES if own.get(ns) and host.get(ns) and own[ns] != host[ns]]
    rows["Own namespaces"] = ", ".join(separate) if separate else "none"
    entries = snap.get("root_entries")
    if entries is None:
        rows["What it sees at /"] = "?"
    else:
        shown = ", ".join(entries[:8]) + (", ..." if len(entries) > 8 else "")
        rows["What it sees at /"] = f"{len(entries)} entries: {shown}"
    return rows
