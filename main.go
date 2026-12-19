package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/yairp7/ebpf-dns-filter-example/blocker"
)

func main() {
	flag.Parse()

	blockedNames := flag.Args()
	if len(blockedNames) == 0 {
		log.Fatalf("usage: %s <name> [name...]", os.Args[0])
	}

	ctx, cancelFunc := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer cancelFunc()

	if err := blocker.Run(ctx, "eth0", blockedNames); err != nil {
		log.Fatalf("Failed running the blocker: %v", err)
	}
}
