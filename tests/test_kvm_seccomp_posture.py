from pathlib import Path

import pytest

from fcsurface import kvm, posture, seccomp
from fcsurface.trace import parse

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def vm():
    return parse((FIX / "microvm.strace").read_text())


@pytest.mark.parametrize(
    "path,target",
    [
        ("/dev/kvm", "system"),
        ("/dev/kvm<char 10:232>", "system"),
        ("anon_inode:kvm-vm", "vm"),
        ("anon_inode:kvm-vcpu:3", "vcpu"),
        ("anon_inode:kvm-arm-vgic-v3", "device"),
        ("anon_inode:[eventfd]", None),
        ("/dev/null", None),
    ],
)
def test_classify(path, target):
    assert kvm.classify(path) == target


def test_kvm_summary(vm):
    s = kvm.summarize(kvm.kvm_calls(vm.events))
    assert s["system"] == {"KVM_GET_API_VERSION": 1, "KVM_CREATE_VM": 1}
    assert s["vm"] == {"KVM_CREATE_VCPU": 1, "KVM_CREATE_DEVICE": 1}
    assert s["vcpu"]["KVM_RUN"] == 3
    assert s["device"] == {"KVM_SET_DEVICE_ATTR": 1}


def test_non_kvm_ioctls_skipped():
    t = parse("1 17:00:00.1 ioctl(0<pipe:[1]>, TCGETS, 0xff) = -1 ENOTTY (Inappropriate ioctl for device)\n")
    assert kvm.kvm_calls(t.events) == []


def test_policy_counts_each_syscall_once():
    p = seccomp.load(FIX / "seccomp-filter.json")
    assert p["vmm"] == ["epoll_pwait", "exit_group", "ioctl", "lseek", "read"]
    assert p["vcpu"] == ["exit", "ioctl", "write"]
    assert seccomp.argument_checked(FIX / "seccomp-filter.json")["vmm"] == ["ioctl"]


def test_after_install_is_per_thread(vm):
    after = seccomp.after_install(vm.events)
    # Thread 102's filter is confirmed on its "resumed" line, so its first
    # KVM_RUN is the first event that counts for it.
    assert all(e.tid in (101, 102) for e in after)
    assert {e.name for e in after} == {"ioctl", "write", "epoll_pwait", "read", "lseek", "exit", "exit_group"}
    assert not any(e.name in ("clone3", "prctl", "openat") for e in after)


def test_posture_collect_and_describe():
    snap = posture.collect(500, proc_root=str(FIX / "proc"))
    assert snap["threads"] == {"500": "firecracker", "501": "fc_vcpu 0"}
    assert snap["root_entries"] == ["dev", "firecracker", "vmlinux"]
    rows = posture.describe(snap)
    assert rows["User id"] == "10000 (not root)"
    assert rows["Effective capabilities"] == "0"
    assert rows["No new privileges"] == "yes"
    assert rows["Seccomp"] == "filter (1 filters)"
    assert rows["Own namespaces"] == "mnt, pid"
    assert rows["What it sees at /"].startswith("3 entries")


@pytest.mark.parametrize("mask,count", [("0000000000000000", 0), ("00000000a80425fb", 14), ("000001ffffffffff", 41)])
def test_cap_count(mask, count):
    assert posture.cap_count(mask) == count
