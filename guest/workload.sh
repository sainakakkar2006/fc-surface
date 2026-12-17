#!/bin/sh
# The same workload runs in the microVM guest and in the container.
# FCS_START and FCS_END mark the window that the report compares.
echo FCS_START
mkdir -p /tmp/fcs
i=0
while [ "$i" -lt 200 ]; do
  echo "$i" > "/tmp/fcs/f$i"
  i=$((i + 1))
done
cat /tmp/fcs/f* | sha256sum > /tmp/fcs/sum
ls -la /usr/bin > /dev/null
dd if=/dev/zero of=/tmp/fcs/big bs=1M count=16 2>/dev/null
sha256sum /tmp/fcs/big > /dev/null
uname -a > /dev/null
rm -rf /tmp/fcs
sync
echo FCS_END
