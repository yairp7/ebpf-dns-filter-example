package consumer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/yairp7/ebpf-dns-filter-example/filter"
)

type Consumer struct {
	eventsChan chan filter.Event
}

func New() *Consumer {
	return &Consumer{
		eventsChan: make(chan filter.Event),
	}
}

func (c *Consumer) Consume(
	ctx context.Context,
	events *ebpf.Map,
) error {
	defer close(c.eventsChan)

	reader, err := ringbuf.NewReader(events)
	if err != nil {
		return err
	}
	defer reader.Close()

	// ReadInto doesn't watch ctx, so closing the reader is what unblocks it.
	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	var record ringbuf.Record
	var event filter.Event

	for {
		// ReadInto reuses the record's underlying byte slice to minimize allocations
		if err := reader.ReadInto(&record); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return err
		}

		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("parsing event: %v", err)
			continue
		}

		select {
		case c.eventsChan <- event:
		case <-ctx.Done():
			return nil
		}
	}
}

func (c *Consumer) Events() <-chan filter.Event {
	return c.eventsChan
}
