#!/usr/bin/env bash
# Run as root inside the Lima VM. Runs the same workload in a Docker container
# with Docker's default seccomp profile and capabilities, and traces it.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$REPO/results/raw"
mkdir -p "$OUT"
docker rm -f fcs-ct >/dev/null 2>&1 || true
# The container waits for /tmp/go so strace can attach before the workload.
docker run -d --name fcs-ct --tmpfs /tmp --network none fcs-rootfs \
  /bin/sh -c 'while [ ! -e /tmp/go ]; do sleep 0.2; done; exec /bin/sh /fcs/workload.sh' >/dev/null
pid="$(docker inspect -f '{{.State.Pid}}' fcs-ct)"
PYTHONPATH="$REPO/src" python3 -m fcsurface posture "$pid" > "$OUT/container-posture.json"
strace -f -tt -yy -s 256 -p "$pid" -o "$OUT/container.strace" &
tracer=$!
sleep 1
docker exec fcs-ct touch /tmp/go
docker wait fcs-ct >/dev/null
wait "$tracer" || true
docker logs fcs-ct > "$OUT/container-console.log" 2>&1
docker rm fcs-ct >/dev/null
echo "container done: $(wc -l < "$OUT/container.strace") trace lines"
