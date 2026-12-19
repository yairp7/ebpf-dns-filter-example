package filter

//go:generate go tool bpf2go -target bpfel -type event filter filter.bpf.c -- -I../headers
