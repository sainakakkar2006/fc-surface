"""Compare what the host kernel sees from a Firecracker microVM and from a
container running the same workload, and write it up as Markdown and JSON."""

from __future__ import annotations

from collections import Counter

from . import kvm, posture, seccomp
from .trace import Event, Trace, find_window, window


def exec_index(trace: Trace, needle: str = "firecracker") -> int | None:
    """Index of the successful execve that started the VMM, or None."""
    found = None
    for e in trace.events:
        if e.name == "execve" and needle in e.args.split(",")[0] and e.ret == "0":
            found = e.index
    return found


def thread_sets(events: list[Event], names: dict[str, str]) -> dict[str, set[str]]:
    """Distinct syscalls per thread name. Thread ids missing from the
    snapshot (jailer steps, short-lived helpers) go under "other"."""
    out: dict[str, set[str]] = {}
    for e in events:
        label = names.get(str(e.tid), "other")
        out.setdefault(label, set()).add(e.name)
    return out


def side(trace: Trace, snap: dict | None, vmm: bool, policy: dict[str, list[str]] | None = None) -> dict:
    bounds = find_window(trace)
    win = window(trace, bounds)
    data = {
        "window_found": bounds is not None,
        "all_calls": len(trace.events),
        "all_distinct": sorted(trace.names()),
        "window_calls": len(win),
        "window_distinct": sorted({e.name for e in win}),
        "window_counts": dict(Counter(e.name for e in win).most_common()),
    }
    if vmm:
        cut = exec_index(trace)
        after = trace.events if cut is None else trace.events[cut:]
        before = [] if cut is None else trace.events[:cut]
        data["jailer_distinct"] = sorted({e.name for e in before})
        data["vmm_distinct"] = sorted({e.name for e in after})
        names = (snap or {}).get("threads", {})
        data["threads"] = {k: sorted(v) for k, v in sorted(thread_sets(after, names).items())}
        data["kvm_all"] = {t: dict(c.most_common()) for t, c in kvm.summarize(kvm.kvm_calls(after)).items()}
        data["kvm_window"] = {t: dict(c.most_common()) for t, c in kvm.summarize(kvm.kvm_calls(win)).items()}
        filtered = {e.name for e in seccomp.after_install(after)}
        data["after_filter_distinct"] = sorted(filtered)
        if policy:
            allowed = set().union(*policy.values())
            data["policy"] = {k: len(v) for k, v in policy.items()}
            data["policy_union"] = len(allowed)
            data["outside_policy"] = sorted(filtered - allowed)
    if snap and "status" in snap:
        data["posture"] = posture.describe(snap)
    return data


def build(
    microvm: Trace,
    microvm_snap: dict | None,
    container: Trace,
    container_snap: dict | None,
    policy: dict[str, list[str]] | None = None,
) -> dict:
    vm = side(microvm, microvm_snap, vmm=True, policy=policy)
    ct = side(container, container_snap, vmm=False)
    vm_set, ct_set = set(vm["window_distinct"]), set(ct["window_distinct"])
    return {
        "microvm": vm,
        "container": ct,
        "only_container": sorted(ct_set - vm_set),
        "only_microvm": sorted(vm_set - ct_set),
        "both": sorted(vm_set & ct_set),
    }


def _codes(names) -> str:
    return ", ".join(f"`{n}`" for n in names) if names else "none"


def markdown(r: dict) -> str:
    vm, ct = r["microvm"], r["container"]
    lines = ["# fc-surface results", ""]
    if not (vm["window_found"] and ct["window_found"]):
        lines += ["**Warning:** a workload marker was missing from a trace, so the workload numbers below are empty or partial.", ""]
    lines += [
        "Same workload, two ways to isolate it. The microVM column counts syscalls the Firecracker",
        "VMM made on the host. The container column counts syscalls the workload made on the host",
        "kernel directly.",
        "",
        "| | microVM (Firecracker VMM) | container (Docker defaults) |",
        "|---|---|---|",
        f"| Distinct syscalls during the workload | {len(vm['window_distinct'])} | {len(ct['window_distinct'])} |",
        f"| Syscall calls during the workload | {vm['window_calls']} | {ct['window_calls']} |",
        f"| Distinct syscalls, whole trace | {len(vm['all_distinct'])} | {len(ct['all_distinct'])} |",
        "",
        "## Where the two differ (workload window)",
        "",
        f"- Only the container reached: {_codes(r['only_container'])}",
        f"- Only the VMM made: {_codes(r['only_microvm'])}",
        f"- Both: {_codes(r['both'])}",
        "",
        "## Firecracker phases",
        "",
        f"- Jailer setup ({len(vm.get('jailer_distinct', []))} distinct): {_codes(vm.get('jailer_distinct', []))}",
        f"- VMM after exec ({len(vm.get('vmm_distinct', []))} distinct): {_codes(vm.get('vmm_distinct', []))}",
        "",
        "### VMM syscalls by thread",
        "",
        "| Thread | Count | Syscalls |",
        "|---|---|---|",
    ]
    for name, calls in vm.get("threads", {}).items():
        lines.append(f"| {name} | {len(calls)} | {_codes(calls)} |")
    lines += [
        "",
        "## Firecracker's own seccomp filter",
        "",
        f"- Syscalls the VMM threads made after installing their filter: {len(vm.get('after_filter_distinct', []))}",
    ]
    if "policy" in vm:
        per = ", ".join(f"{k} {n}" for k, n in vm["policy"].items())
        lines += [
            f"- Allowed by the shipped filter: {per} (union {vm['policy_union']})",
            f"- Made after the filter but not in it: {_codes(vm['outside_policy'])}",
        ]
    else:
        lines.append("- No filter JSON given, so allowed counts are not shown.")
    lines += ["", "## KVM ioctls (whole VMM run)", "", "| Object | Request | Calls |", "|---|---|---|"]
    for target in ("system", "vm", "vcpu", "device"):
        for req, n in vm.get("kvm_all", {}).get(target, {}).items():
            lines.append(f"| {target} | `{req}` | {n} |")
    if "posture" in vm or "posture" in ct:
        lines += ["", "## What each process is locked into", "", "| | microVM (VMM) | container |", "|---|---|---|"]
        keys = list((vm.get("posture") or ct.get("posture")).keys())
        for k in keys:
            lines.append(f"| {k} | {vm.get('posture', {}).get(k, '?')} | {ct.get('posture', {}).get(k, '?')} |")
    lines.append("")
    return "\n".join(lines)
