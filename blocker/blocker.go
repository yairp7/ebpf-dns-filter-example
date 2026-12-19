package blocker

import (
	"context"
	"fmt"
	"log"
	"sync"

	"github.com/yairp7/ebpf-dns-filter-example/consumer"
	"github.com/yairp7/ebpf-dns-filter-example/filter"
)

func Run(
	ctx context.Context,
	interfaceName string,
	blockedNames []string,
) error {
	f := &filter.Filter{}

	if err := f.LoadFilter(interfaceName, blockedNames); err != nil {
		return fmt.Errorf("loading eBPF program: %w", err)
	}
	defer f.Close()

	description, err := f.Describe()
	if err != nil {
		return fmt.Errorf("describing eBPF program: %w", err)
	}
	log.Printf("attached to %s egress: %s. Ctrl-C to stop", interfaceName, description)

	c := consumer.New()

	var consumeErr error
	wg := sync.WaitGroup{}
	wg.Go(func() {
		consumeErr = c.Consume(ctx, f.RingBuffer())
	})

	// Consume closes the events channel when ctx is done, which ends this loop.
	for e := range c.Events() {
		name, err := e.Name()
		if err != nil {
			log.Printf("Failed decoding name: %v", err)
			continue
		}

		log.Printf("blocked: %s", name)
	}

	wg.Wait()

	if consumeErr != nil {
		return fmt.Errorf("consuming events: %w", consumeErr)
	}

	return nil
}
