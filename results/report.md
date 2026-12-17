# fc-surface results

Same workload, two ways to isolate it. The microVM column counts syscalls the Firecracker
VMM made on the host. The container column counts syscalls the workload made on the host
kernel directly.

| | microVM (Firecracker VMM) | container (Docker defaults) |
|---|---|---|
| Distinct syscalls during the workload | 5 | 44 |
| Syscall calls during the workload | 554 | 6477 |
| Distinct syscalls, whole trace | 61 | 51 |

## Where the two differ (workload window)

- Only the container reached: `brk`, `chdir`, `clone`, `close`, `connect`, `dup3`, `execve`, `exit_group`, `faccessat`, `fadvise64`, `fcntl`, `fstat`, `fstatfs`, `getdents64`, `getrandom`, `lgetxattr`, `listxattr`, `mkdirat`, `mmap`, `mprotect`, `munmap`, `newfstatat`, `openat`, `pipe2`, `prlimit64`, `readlinkat`, `rseq`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `set_robust_list`, `set_tid_address`, `socket`, `statfs`, `statx`, `sync`, `umask`, `uname`, `unlinkat`, `wait4`
- Only the VMM made: `epoll_pwait`
- Both: `ioctl`, `lseek`, `read`, `write`

## Firecracker phases

- Jailer setup (43 distinct): `brk`, `chdir`, `clock_gettime`, `clone`, `close`, `close_range`, `copy_file_range`, `execve`, `exit_group`, `fchmodat`, `fchown`, `fchownat`, `fcntl`, `fstat`, `getpid`, `getrandom`, `getsid`, `lseek`, `mkdirat`, `mknodat`, `mmap`, `mount`, `mprotect`, `munmap`, `newfstatat`, `openat`, `pivot_root`, `ppoll`, `prlimit64`, `read`, `readlinkat`, `rt_sigaction`, `rt_sigprocmask`, `sched_getaffinity`, `set_tid_address`, `setgid`, `setgroups`, `setuid`, `sigaltstack`, `umount2`, `unlinkat`, `unshare`, `write`
- VMM after exec (41 distinct): `brk`, `clock_gettime`, `clone`, `close`, `dup`, `dup3`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `execve`, `exit`, `exit_group`, `fcntl`, `fstat`, `futex`, `getrandom`, `gettid`, `ioctl`, `lseek`, `madvise`, `mmap`, `mprotect`, `munmap`, `newfstatat`, `openat`, `ppoll`, `prctl`, `prlimit64`, `read`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `seccomp`, `set_tid_address`, `sigaltstack`, `timerfd_create`, `timerfd_settime`, `tkill`, `uname`, `write`

### VMM syscalls by thread

| Thread | Count | Syscalls |
|---|---|---|
| fc_vcpu 0 | 15 | `close`, `exit`, `futex`, `gettid`, `ioctl`, `mmap`, `mprotect`, `munmap`, `prctl`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `seccomp`, `sigaltstack`, `write` |
| firecracker | 38 | `brk`, `clock_gettime`, `clone`, `close`, `dup`, `dup3`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `execve`, `exit_group`, `fcntl`, `fstat`, `futex`, `getrandom`, `ioctl`, `lseek`, `madvise`, `mmap`, `mprotect`, `munmap`, `newfstatat`, `openat`, `ppoll`, `prctl`, `prlimit64`, `read`, `rt_sigaction`, `rt_sigprocmask`, `seccomp`, `set_tid_address`, `sigaltstack`, `timerfd_create`, `timerfd_settime`, `tkill`, `uname`, `write` |

## Firecracker's own seccomp filter

- Syscalls the VMM threads made after installing their filter: 17
- Allowed by the shipped filter: vmm 51, api 32, vcpu 27 (union 51)
- Made after the filter but not in it: none

## KVM ioctls (whole VMM run)

| Object | Request | Calls |
|---|---|---|
| system | `KVM_CHECK_EXTENSION` | 11 |
| system | `KVM_GET_API_VERSION` | 1 |
| system | `KVM_CREATE_VM` | 1 |
| system | `KVM_GET_VCPU_MMAP_SIZE` | 1 |
| vm | `KVM_IRQFD` | 4 |
| vm | `KVM_CREATE_DEVICE` | 2 |
| vm | `KVM_CHECK_EXTENSION` | 1 |
| vm | `KVM_CREATE_VCPU` | 1 |
| vm | `KVM_ARM_PREFERRED_TARGET` | 1 |
| vm | `KVM_SET_USER_MEMORY_REGION` | 1 |
| vm | `KVM_IOEVENTFD` | 1 |
| vcpu | `KVM_RUN` | 1014 |
| vcpu | `KVM_SET_ONE_REG` | 4 |
| vcpu | `KVM_HAS_DEVICE_ATTR` | 1 |
| vcpu | `KVM_SET_DEVICE_ATTR` | 1 |
| vcpu | `KVM_ARM_VCPU_INIT` | 1 |
| vcpu | `KVM_ARM_SET_DEVICE_ADDR or KVM_GET_ONE_REG` | 1 |
| device | `KVM_SET_DEVICE_ATTR` | 6 |

## What each process is locked into

| | microVM (VMM) | container |
|---|---|---|
| User id | 10000 (not root) | 0 (root) |
| Effective capabilities | 0 | 14 |
| No new privileges | yes | no |
| Seccomp | filter (1 filters) | filter (1 filters) |
| Own namespaces | mnt, pid | cgroup, ipc, mnt, net, pid, uts |
| What it sees at / | 8 entries: dev, firecracker, firecracker.pid, rootfs.ext4, run, sys, vm.json, vmlinux | 15 entries: .dockerenv, bin, dev, etc, fcs, home, lib, proc, ... |
