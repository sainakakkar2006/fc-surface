"""Parse strace output recorded with: strace -f -tt -yy -s 256 -o FILE.

Each line looks like one of these:

    1234 12:00:01.000001 openat(AT_FDCWD</>, "/etc/hosts", O_RDONLY) = 3</etc/hosts>
    1234 12:00:01.000002 read(3</etc/hosts>,  <unfinished ...>
    1235 12:00:01.000003 <... read resumed>"127.0.0.1 localhost\n", 256) = 20
    1234 12:00:01.000004 --- SIGCHLD {si_signo=SIGCHLD, ...} ---
    1234 12:00:01.000005 +++ exited with 0 +++

The PID column is a thread id, so threads of one process show up separately.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_LINE = re.compile(r"^(?:(?P<pid>\d+)\s+)?(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<rest>.*)$")
_CALL = re.compile(r"^(?P<name>[a-z_][a-z0-9_]*)\((?P<body>.*)$")
_RESUMED = re.compile(r"^<\.\.\. (?P<name>[a-z_][a-z0-9_]*) resumed>")
_UNFINISHED = " <unfinished ...>"


@dataclass
class Event:
    """One syscall as strace saw it."""

    index: int
    tid: int
    time: str
    name: str
    args: str
    ret: str | None = None
    unfinished: bool = False


@dataclass
class Trace:
    events: list[Event] = field(default_factory=list)
    exits: dict[int, str] = field(default_factory=dict)
    signals: list[tuple[int, str]] = field(default_factory=list)

    def tids(self) -> set[int]:
        return {e.tid for e in self.events}

    def names(self) -> set[str]:
        return {e.name for e in self.events}


def parse(text: str) -> Trace:
    trace = Trace()
    for raw in text.splitlines():
        m = _LINE.match(raw.rstrip())
        if not m:
            continue
        tid = int(m.group("pid") or 0)
        time = m.group("time")
        rest = m.group("rest")

        if rest.startswith("+++"):
            trace.exits[tid] = rest.strip("+ ").strip()
            continue
        if rest.startswith("---"):
            trace.signals.append((tid, rest.strip("- ").strip()))
            continue
        if _RESUMED.match(rest):
            # The call was already counted on its "unfinished" line. Attach the
            # return value to that event if we can find it.
            name = _RESUMED.match(rest).group("name")
            ret = _return_value(rest)
            for event in reversed(trace.events):
                if event.tid == tid and event.name == name and event.unfinished:
                    event.ret = ret
                    event.unfinished = False
                    break
            continue

        c = _CALL.match(rest)
        if not c:
            continue
        name, body = c.group("name"), c.group("body")
        if body.endswith(_UNFINISHED):
            args = body[: -len(_UNFINISHED)].rstrip().rstrip(",").rstrip()
            trace.events.append(Event(len(trace.events), tid, time, name, args, None, True))
            continue
        args, ret = _split_return(body)
        trace.events.append(Event(len(trace.events), tid, time, name, args, ret))
    return trace


def _split_return(body: str) -> tuple[str, str | None]:
    cut = body.rfind(") = ")
    if cut == -1:
        # "= ?" for calls that never return, such as exit_group.
        cut = body.rfind(") ")
        if cut == -1:
            return body.rstrip(")"), None
        return body[:cut], body[cut + 2 :].lstrip("= ").strip() or None
    return body[:cut], body[cut + 4 :].strip()


def _return_value(rest: str) -> str | None:
    cut = rest.rfind(") = ")
    return rest[cut + 4 :].strip() if cut != -1 else None


# ---------------------------------------------------------------- write data

_WRITE_ARGS = re.compile(r'^\s*(?P<fd>\d+)(?:<.*?>)?,\s*"(?P<data>(?:[^"\\]|\\.)*)"')


def decode_c_string(s: str) -> bytes:
    """Turn strace's C-style string (with \\n, \\x41, \\101 escapes) into bytes."""
    out = bytearray()
    i = 0
    simple = {"n": 10, "r": 13, "t": 9, "v": 11, "f": 12, "a": 7, "b": 8, "e": 27, '"': 34, "\\": 92, "'": 39}
    while i < len(s):
        ch = s[i]
        if ch != "\\" or i + 1 == len(s):
            out += ch.encode()
            i += 1
            continue
        nxt = s[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == "x":
            hexpart = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2 :])
            if hexpart:
                out.append(int(hexpart.group(), 16))
                i += 2 + len(hexpart.group())
            else:
                out += b"\\x"
                i += 2
        elif nxt in "01234567":
            octal = re.match(r"[0-7]{1,3}", s[i + 1 :]).group()
            out.append(int(octal, 8) & 0xFF)
            i += 1 + len(octal)
        else:
            out += nxt.encode()
            i += 2
    return bytes(out)


def written_bytes(event: Event) -> tuple[int, bytes] | None:
    """Return (fd, data) for a write call, or None if it is not one."""
    if event.name != "write":
        return None
    m = _WRITE_ARGS.match(event.args)
    if not m:
        return None
    return int(m.group("fd")), decode_c_string(m.group("data"))


def find_window(trace: Trace, start: bytes = b"FCS_START", end: bytes = b"FCS_END", fd: int = 1) -> tuple[int, int] | None:
    """Find the events between two markers printed on one file descriptor.

    Firecracker's serial console may write the guest's output one byte at a
    time, so markers are searched in the joined stream of everything written
    to that fd, not in single write calls. Returns (first, last) event indexes,
    both inclusive, or None when a marker is missing.
    """
    stream = bytearray()
    owner: list[int] = []  # owner[i] = event index that wrote stream byte i
    for event in trace.events:
        w = written_bytes(event)
        if w is None or w[0] != fd:
            continue
        stream += w[1]
        owner += [event.index] * len(w[1])
    s = stream.find(start)
    if s == -1:
        return None
    e = stream.find(end, s + len(start))
    if e == -1:
        return None
    return owner[s], owner[e + len(end) - 1]


def window(trace: Trace, bounds: tuple[int, int] | None) -> list[Event]:
    if bounds is None:
        return []
    first, last = bounds
    return [e for e in trace.events if first <= e.index <= last]
