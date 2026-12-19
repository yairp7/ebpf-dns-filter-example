module github.com/yairp7/ebpf-dns-filter-example

go 1.27.5

require github.com/cilium/ebpf v0.22.0

require (
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

tool github.com/cilium/ebpf/cmd/bpf2go
