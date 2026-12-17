#!/usr/bin/env bash
# Run as root inside the Lima VM, after fetch-firecracker.sh.
# Copies the workload into the guest rootfs, then imports that same rootfs as
# a Docker image, so the microVM and the container run identical binaries.
set -euo pipefail
FCS_HOME="${FCS_HOME:-/var/lib/fcsurface}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
mnt="$(mktemp -d)"
mount -o loop "$FCS_HOME/rootfs.ext4" "$mnt"
trap 'umount "$mnt"; rmdir "$mnt"' EXIT
mkdir -p "$mnt/fcs"
install -m 0755 "$REPO/guest/init.sh" "$REPO/guest/workload.sh" "$mnt/fcs/"
docker image rm -f fcs-rootfs >/dev/null 2>&1 || true
tar -C "$mnt" --exclude=./lost+found -c . | docker import - fcs-rootfs >/dev/null
echo "guest rootfs ready, docker image fcs-rootfs imported"
