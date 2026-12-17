from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import posture, report, seccomp
from .trace import find_window, parse, window


def _load(path: str | None) -> dict | None:
    return json.loads(Path(path).read_text()) if path else None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fcsurface", description="Measure the host attack surface of a Firecracker microVM.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("posture", help="snapshot a running process's user, caps, seccomp and namespaces")
    s.add_argument("pid", type=int)
    s.add_argument("--proc", default="/proc")

    s = sub.add_parser("summary", help="quick look at one strace file")
    s.add_argument("trace")

    s = sub.add_parser("report", help="compare a microVM trace with a container trace")
    s.add_argument("--microvm-trace", required=True)
    s.add_argument("--microvm-posture")
    s.add_argument("--container-trace", required=True)
    s.add_argument("--container-posture")
    s.add_argument("--seccomp-policy", help="Firecracker's seccomp-filter-<version>-<arch>.json")
    s.add_argument("--md", help="write Markdown here (default: stdout)")
    s.add_argument("--json", help="write JSON here")

    a = p.parse_args(argv)

    if a.cmd == "posture":
        json.dump(posture.collect(a.pid, a.proc), sys.stdout, indent=2)
        print()
        return 0

    if a.cmd == "summary":
        t = parse(Path(a.trace).read_text(errors="replace"))
        win = window(t, find_window(t))
        print(f"events: {len(t.events)}  threads: {len(t.tids())}  distinct syscalls: {len(t.names())}")
        print(f"workload window: {len(win)} events, {len({e.name for e in win})} distinct" if win else "workload window: markers not found")
        return 0

    r = report.build(
        parse(Path(a.microvm_trace).read_text(errors="replace")),
        _load(a.microvm_posture),
        parse(Path(a.container_trace).read_text(errors="replace")),
        _load(a.container_posture),
        seccomp.load(a.seccomp_policy) if a.seccomp_policy else None,
    )
    md = report.markdown(r)
    if a.md:
        Path(a.md).write_text(md)
    else:
        print(md)
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
