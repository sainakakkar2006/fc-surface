#!/usr/bin/env bash
# Run as root inside the Lima VM. Boots the guest under the jailer with strace
# on the whole process tree, and snapshots the VMM's posture while it runs.
set -euo pipefail
FCS_HOME="${FCS_HOME:-/var/lib/fcsurface}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$REPO/results/raw"
ID=fcs
BASE=/srv/jailer
CHROOT="$BASE/firecracker/$ID/root"
FC_UID=10000

mkdir -p "$OUT"
rm -rf "$BASE/firecracker/$ID"
mkdir -p "$CHROOT"
cp "$FCS_HOME/vmlinux" "$CHROOT/vmlinux"
cp --sparse=always "$FCS_HOME/rootfs.ext4" "$CHROOT/rootfs.ext4"
cat > "$CHROOT/vm.json" <<JSON
{
  "boot-source": {
    "kernel_image_path": "vmlinux",
    "boot_args": "console=ttyS0 reboot=k panic=1 quiet init=/fcs/init.sh"
  },
  "drives": [
    {"drive_id": "rootfs", "path_on_host": "rootfs.ext4", "is_root_device": true, "is_read_only": false}
  ],
  "machine-config": {"vcpu_count": 1, "mem_size_mib": 256}
}
JSON
chown -R "$FC_UID:$FC_UID" "$CHROOT"

strace -f -tt -yy -s 256 -o "$OUT/microvm.strace" \
  "$FCS_HOME/bin/jailer" --id "$ID" \
    --exec-file "$FCS_HOME/bin/firecracker" \
    --uid "$FC_UID" --gid "$FC_UID" \
    --chroot-base-dir "$BASE" --cgroup-version 2 --new-pid-ns \
    -- --config-file vm.json --no-api \
  > "$OUT/microvm-console.log" 2>&1 &
tracer=$!

# Wait for the VMM's vCPU thread, then snapshot it.
pid=""
for _ in $(seq 1 100); do
  pid="$(pgrep -x firecracker | tail -1 || true)"
  if [ -n "$pid" ] && grep -qs fc_vcpu /proc/"$pid"/task/*/comm; then break; fi
  sleep 0.1
done
if [ -z "$pid" ]; then
  echo "firecracker never started; see $OUT/microvm-console.log" >&2
  wait "$tracer" || true
  exit 1
fi
PYTHONPATH="$REPO/src" python3 -m fcsurface posture "$pid" > "$OUT/microvm-posture.json"
cp "$FCS_HOME"/seccomp-filter-*.json "$OUT/seccomp-filter.json"
wait "$tracer" || true
echo "microvm done: $(wc -l < "$OUT/microvm.strace") trace lines"
