import json
from pathlib import Path

from fcsurface import report, seccomp
from fcsurface.cli import main
from fcsurface.trace import parse

FIX = Path(__file__).parent / "fixtures"


def build():
    return report.build(
        parse((FIX / "microvm.strace").read_text()),
        {"threads": {"101": "firecracker", "102": "fc_vcpu 0"}},
        parse((FIX / "container.strace").read_text()),
        None,
        seccomp.load(FIX / "seccomp-filter.json"),
    )


def test_exec_index_finds_the_vmm_not_the_jailer():
    t = parse((FIX / "microvm.strace").read_text())
    assert t.events[report.exec_index(t)].args.startswith('"/firecracker"')


def test_phases_split_at_exec():
    r = build()["microvm"]
    assert "pivot_root" in r["jailer_distinct"]
    assert "pivot_root" not in r["vmm_distinct"]
    assert "KVM_CREATE_VM" in r["kvm_all"]["system"]


def test_threads_named_from_snapshot():
    r = build()["microvm"]
    assert set(r["threads"]) == {"firecracker", "fc_vcpu 0"}
    assert "prctl" in r["threads"]["fc_vcpu 0"]


def test_window_comparison():
    r = build()
    assert r["container"]["window_found"] and r["microvm"]["window_found"]
    assert "clone" in r["only_container"]
    assert "epoll_pwait" in r["only_microvm"]
    assert "write" in r["both"]


def test_policy_self_check_passes_on_fixture():
    r = build()["microvm"]
    assert r["outside_policy"] == []
    assert r["policy_union"] == 7


def test_policy_self_check_flags_unlisted_call():
    t = parse(
        "1 17:00:00.1 seccomp(SECCOMP_SET_MODE_FILTER, 0, {len=1}) = 0\n"
        '1 17:00:00.2 openat(AT_FDCWD</>, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)\n'
    )
    r = report.side(t, None, vmm=True, policy={"vmm": ["read"]})
    assert r["outside_policy"] == ["openat"]


def test_markdown_warns_when_marker_missing():
    empty = parse("")
    md = report.markdown(report.build(empty, None, empty, None))
    assert "Warning" in md


def test_cli_report_writes_files(tmp_path):
    md, js = tmp_path / "r.md", tmp_path / "r.json"
    code = main([
        "report",
        "--microvm-trace", str(FIX / "microvm.strace"),
        "--container-trace", str(FIX / "container.strace"),
        "--seccomp-policy", str(FIX / "seccomp-filter.json"),
        "--md", str(md), "--json", str(js),
    ])
    assert code == 0
    assert "| Distinct syscalls during the workload |" in md.read_text()
    assert json.loads(js.read_text())["microvm"]["window_found"] is True
