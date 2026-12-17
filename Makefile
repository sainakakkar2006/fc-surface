VM ?= fc-surface

.PHONY: vm fetch lab test clean

vm:        ## create and boot the Lima VM (first time only)
	limactl start --name=$(VM) --tty=false lima/fc-surface.yaml

fetch:     ## download Firecracker, the guest kernel and rootfs inside the VM
	limactl shell $(VM) -- bash $(CURDIR)/scripts/fetch-firecracker.sh
	limactl shell $(VM) -- sudo bash $(CURDIR)/scripts/prepare-guest.sh

lab:       ## run both traces and write results/report.md
	./scripts/run-lab.sh

test:
	uv run --quiet --with pytest pytest -q

clean:
	rm -rf results/raw
