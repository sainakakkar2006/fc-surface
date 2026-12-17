# fc-surface

<!-- BADGES:START -->
<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Firecracker-v1.18.0-orange" alt="Firecracker v1.18.0">
  <img src="https://img.shields.io/badge/runs%20on-Apple%20M3%2B%20via%20Lima-lightgrey" alt="Apple M3 or later via Lima">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license">
</p>
<!-- BADGES:END -->

Author: Saina Kakkar

### Project Description

People say a microVM is safer than a container because the host kernel is less exposed. I wanted to see that with my own numbers instead of repeating it.

fc-surface boots a Firecracker microVM on my MacBook (inside a Lima VM with nested virtualization), runs a small workload in it, and traces the Firecracker process on the host with strace. Then it runs the exact same workload, on the exact same Ubuntu rootfs, in a Docker container with default settings, and traces that too. A Python tool reads both traces and writes one report: which syscalls reached the host kernel, which KVM ioctls the VMM used, what Firecracker's own seccomp filter allows, and what the jailer locked the process into.

The short answer from my run:

| | microVM (Firecracker VMM) | container (Docker defaults) |
|---|---|---|
| Distinct syscalls during the workload | 5 | 44 |
| Syscall calls during the workload | 554 | 6477 |
| User id of the process | 10000 (not root) | 0 (root) |
| Effective capabilities | 0 | 14 |
| What it sees at `/` | 8 entries (kernel, disk image, config, a few device nodes) | the whole Ubuntu tree |

During the workload the VMM only made `epoll_pwait`, `ioctl`, `lseek`, `read` and `write`. Everything else the guest did (forking, exec, opening files, mmap) was handled by the guest kernel and never reached the host. The full report is in [results/report.md](results/report.md).

### How it works

```mermaid
flowchart LR
  mac[MacBook M5, macOS 26] --> lima[Lima VM: Ubuntu 24.04, vz, nested virt]
  lima --> jailer[jailer: chroot, uid 10000, new pid and mount ns, cgroup v2]
  jailer --> fc[Firecracker VMM + seccomp per thread]
  fc --> guest[guest: kernel 6.1 + workload.sh]
  lima --> docker[Docker container: same rootfs, same workload.sh]
  fc -. strace -f .-> t1[microvm.strace]
  docker -. strace -f .-> t2[container.strace]
  t1 --> rep[fcsurface report]
  t2 --> rep
  rep --> md[results/report.md]
```

The workload prints `FCS_START` and `FCS_END`, so the report can cut out just the workload part of each trace. In the microVM those markers come out of the guest's serial console, which Firecracker writes to its stdout one byte at a time. That is why the parser joins everything written to fd 1 before it looks for the markers.

| Part | What it does |
|---|---|
| `lima/fc-surface.yaml` | Lima VM with `nestedVirtualization: true`, only this folder shared |
| `scripts/fetch-firecracker.sh` | Gets the latest Firecracker release and the guest kernel and rootfs from Firecracker's CI bucket |
| `scripts/prepare-guest.sh` | Puts the workload into the rootfs and imports the same rootfs as a Docker image |
| `scripts/run-microvm.sh` | Boots the guest under the jailer with strace and snapshots the VMM's `/proc` state |
| `scripts/run-container.sh` | Same workload in Docker, with strace attached before the workload starts |
| `src/fcsurface/` | strace parser, KVM ioctl grouping, seccomp filter reader, `/proc` posture reader, report |

### Setup

You need an Apple M3 or later on macOS 15 or later (nested virtualization does not work on M1 or M2).

1. `brew install lima`
2. `make vm` (downloads the Ubuntu cloud image, about 600 MB, and installs strace and Docker in the VM)
3. `make fetch` (Firecracker, a 17 MB guest kernel and a 1 GB rootfs image, all inside the VM)
4. `make lab`

Step 4 takes under a minute and writes `results/report.md` and `results/report.json`. The raw traces go to `results/raw/`, which git ignores.

Do not have an M3? The tests and the report do not need the VM:

```bash
make test
PYTHONPATH=src python3 -m fcsurface report --microvm-trace tests/fixtures/microvm.strace --container-trace tests/fixtures/container.strace --seccomp-policy tests/fixtures/seccomp-filter.json
```

### Verify

- `make test` runs 41 tests. They cover the strace parser (unfinished and resumed lines, escaped strings, markers split over several writes), KVM ioctl grouping, the per-thread seccomp cut, the `/proc` reader on a fake `/proc`, and the report.
- After `make lab`, check that `results/report.md` says "Made after the filter but not in it: none". That line compares every syscall a VMM thread made after its own `seccomp()` call with the filter JSON that ships with the release. If it ever lists something, either my parser is wrong or the filter changed.
- `results/raw/microvm-console.log` should show `FCS_START`, `FCS_END` and "Firecracker exiting successfully".

### Limits

- These are observed syscalls from one run, not every syscall that could happen. Counts move a little between runs (`KVM_RUN` was 1012 in one run and 1014 in another).
- strace cannot see inside KVM. Most guest exits are handled in the host kernel and never come back to the VMM, and KVM itself is attack surface. The 1014 `KVM_RUN` calls are only the exits that came back to Firecracker.
- The "host" here is the Lima VM, with Apple's hypervisor under it. On bare-metal x86 the ioctls and the seccomp filter are different.
- The guest kernel and rootfs come from Firecracker's CI folder v1.15, because there was no v1.18 folder yet. The VMM is v1.18.0.
- No network in either case (no net device in the microVM, `--network none` for Docker), so network paths are not measured. The container still shows `socket` and `connect`. Those are `ls -la` trying to reach `/var/run/nscd/socket` to look up user names, which fails.
- The container runs as root with Docker's 14 default capabilities. Rootless Docker or user namespaces would change the posture rows.
- I did not count Docker's default seccomp allowlist, so the report compares observed calls for both sides and the allowed list only for Firecracker.

### Additional Notes

I could have stopped at "it boots", but I wanted numbers I could defend. That is where most of the time went.

Problems I ran into:

- **No guest images for v1.18.** Firecracker's getting-started steps look up the kernel in a CI folder named after the release. For v1.18 that folder was empty, so the fetch script now falls back to the newest `vX.Y` folder that has a kernel.
- **Missing `/dev/kvm` calls.** My first report had no `KVM_CREATE_VM`. strace's `-yy` writes the fd as `/dev/kvm<char 10:232>`, and my matcher wanted exactly `/dev/kvm`. A test now covers that form.
- **Markers one byte at a time.** I expected `write(1, "FCS_START")`. The serial console gave me `"F"`, then `"C"`, and so on. Searching single writes found nothing, so the parser now searches the joined stream and maps the match back to the trace.

This came from advice an infrastructure engineer gave me: start with syscall-level hardening on a Linux box, then look at microVM security. I skipped ahead to the microVM part because I wanted to see the gap first. Next I want to run the same comparison with gVisor, and on an x86 cloud VM where the seccomp filter is different.
