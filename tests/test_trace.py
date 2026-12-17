from pathlib import Path

import pytest

from fcsurface.trace import decode_c_string, find_window, parse, window, written_bytes

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def vm():
    return parse((FIX / "microvm.strace").read_text())


def test_counts_every_call_once(vm):
    # 31 lines: 27 calls, 2 "resumed" lines and 2 exits. Only calls count.
    assert len(vm.events) == 27
    assert sum(1 for e in vm.events if e.name == "epoll_pwait") == 1


def test_resumed_line_fills_in_return_value(vm):
    sec = [e for e in vm.events if e.name == "seccomp" and e.tid == 102][0]
    assert sec.ret == "0"
    assert not sec.unfinished


def test_exits_and_threads(vm):
    assert vm.exits == {102: "exited with 0", 101: "exited with 0"}
    assert vm.tids() == {100, 101, 102}


def test_calls_that_never_return():
    t = parse("7 17:00:00.1 exit_group(0)           = ?\n")
    assert t.events[0].name == "exit_group"
    assert t.events[0].ret == "?"


def test_error_return_kept():
    t = parse('7 17:00:00.1 newfstatat(AT_FDCWD</>, "/x", 0xff, 0) = -1 ENOENT (No such file or directory)\n')
    assert t.events[0].ret.startswith("-1 ENOENT")


def test_line_without_pid_column():
    t = parse('17:00:00.000001 getpid() = 42\n')
    assert t.events[0].tid == 0
    assert t.events[0].name == "getpid"


def test_garbage_lines_ignored():
    t = parse("strace: Process 3247 attached\n\nnot a trace line\n")
    assert t.events == []


@pytest.mark.parametrize(
    "raw,expected",
    [
        (r"FCS\r\n", b"FCS\r\n"),
        (r"\x01\x00", b"\x01\x00"),
        (r"\101\102", b"AB"),
        (r"say \"hi\"", b'say "hi"'),
        (r"back\\slash", b"back\\slash"),
        (r"\33[0m", b"\x1b[0m"),
    ],
)
def test_decode_c_string(raw, expected):
    assert decode_c_string(raw) == expected


def test_written_bytes_handles_tricky_fd_decoration():
    # TCP decorations contain "->" so the fd part has a ">" inside it.
    e = parse('9 17:00:00.1 write(4<TCP:[10.0.0.1:5->10.0.0.2:80]>, "GET /", 5) = 5\n').events[0]
    assert written_bytes(e) == (4, b"GET /")


def test_markers_split_across_writes(vm):
    # The serial console writes "F", "CS_", "START\r\n" separately.
    first, last = find_window(vm)
    assert vm.events[first].args.endswith('"F", 1')
    assert "FCS_END" in vm.events[last].args
    names = {e.name for e in window(vm, (first, last))}
    assert names == {"write", "ioctl", "epoll_pwait", "read", "lseek"}


def test_markers_on_other_fds_are_ignored():
    text = '1 17:00:00.1 write(2</dev/null>, "FCS_START FCS_END", 17) = 17\n'
    assert find_window(parse(text)) is None


def test_missing_end_marker():
    text = '1 17:00:00.1 write(1<pipe:[1]>, "FCS_START\\n", 10) = 10\n'
    assert find_window(parse(text)) is None
    assert window(parse(text), None) == []


def test_marker_inside_a_read_does_not_count():
    ct = parse((FIX / "container.strace").read_text())
    first, _ = find_window(ct)
    assert ct.events[first].name == "write"
