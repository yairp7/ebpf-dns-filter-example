# Run inside the VM: limactl shell dns-filter make

HEADERS := headers/vmlinux.h headers/bpf/bpf_helpers.h

.PHONY: headers generate build
.DEFAULT_GOAL := build

# The kernel's types and libbpf's headers, copied here so the editor on the Mac can read them too.
headers: $(HEADERS)

headers/vmlinux.h:
	mkdir -p headers
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

headers/bpf/bpf_helpers.h:
	mkdir -p headers/bpf
	cp /usr/include/bpf/bpf_helpers.h /usr/include/bpf/bpf_helper_defs.h /usr/include/bpf/bpf_endian.h headers/bpf/

generate: headers
	go generate ./...

build: generate
	go build -o dns-filter .
