# ebpf-dns-filter-example

A basic system-wide ad blocker, written with eBPF and Go. An eBPF program sits on the TC egress hook of `eth0` and checks every outgoing DNS query. When the name is on the blocklist, the program turns the query into a "no such domain" (NXDOMAIN) answer and sends it back in, so the app gets an answer at once. The Go app loads the program, fills the blocklist and logs each blocked name.

The code is explained step by step in the post [eBPF DNS filter in Go](https://pech.blog/posts/ebpf-dns-filter/).

## Layout

| Path | What it holds |
|---|---|
| `main.go` | Reads the names from the command line and starts the blocker |
| `blocker/` | Loads the filter, reads its events and logs the blocked names |
| `filter/filter.bpf.c` | The eBPF program |
| `filter/filter.go` | Loads the program, fills the blocklist map and attaches it with TCX |
| `filter/event.go` | Converts names between text and the DNS wire format |
| `consumer/` | Reads the blocked names from the ring buffer |
| `vm/` | A Lima VM to run it on a Mac |

## Requirements

- Linux with kernel 6.6 or later (for TCX), and an `eth0` interface
- Go 1.27, clang, `bpftool`, `libbpf-dev` and `make`
- root, to load the program

On a Mac, `vm/setup-vm.sh` creates a Lima VM (Ubuntu 24.04) with all of these. It mounts this folder at the same path inside the VM.

## Run

On Linux:

```sh
make
sudo ./dns-filter ad.doubleclick.net
```

On a Mac, from this folder:

```sh
vm/setup-vm.sh
limactl shell dns-filter make
limactl shell dns-filter sudo ./dns-filter ad.doubleclick.net
```

`make` creates `headers/` (`vmlinux.h` from the running kernel and libbpf's headers), runs `bpf2go` to compile the C program and builds the Go app. `dns-filter` takes the names to block as arguments. Then, in another shell:

```sh
curl https://ad.doubleclick.net   # Could not resolve host
```

`systemd-resolved` caches answers. If a name was looked up before you started the blocker, run `sudo resolvectl flush-caches` first.

## Limits

This is a learning example, not a real ad blocker. It only checks IPv4 UDP queries on `eth0`, and it matches exact names only, so blocking `doubleclick.net` doesn't block `ad.doubleclick.net`. It doesn't see DNS over TCP, HTTPS (DoH) or TLS (DoT). It reads the list once at start. The post explains each of these limits.

## License

The Go code is under the [MIT License](LICENSE). `filter/filter.bpf.c` is dual-licensed under MIT or [GPL-2.0](LICENSE-GPL-2.0), so the kernel lets it use GPL-only helpers.
