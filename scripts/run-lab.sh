#!/usr/bin/env bash
# Run from the Mac. Runs both traces inside the Lima VM, then writes
# results/report.md and results/report.json.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
VM="${FCS_VM:-fc-surface}"
cd "$REPO"
limactl shell "$VM" -- sudo bash "$REPO/scripts/run-microvm.sh"
limactl shell "$VM" -- sudo bash "$REPO/scripts/run-container.sh"
PYTHONPATH="$REPO/src" python3 -m fcsurface report \
  --microvm-trace results/raw/microvm.strace \
  --microvm-posture results/raw/microvm-posture.json \
  --container-trace results/raw/container.strace \
  --container-posture results/raw/container-posture.json \
  --seccomp-policy results/raw/seccomp-filter.json \
  --md results/report.md --json results/report.json
echo "wrote results/report.md"
