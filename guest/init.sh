#!/bin/sh
# PID 1 inside the microVM guest. Mounts the basics, waits so the host can
# take its posture snapshot, runs the workload, then resets the guest, which
# makes Firecracker exit.
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs tmp /tmp
sleep 3
/bin/sh /fcs/workload.sh
echo b > /proc/sysrq-trigger
