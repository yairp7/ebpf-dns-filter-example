package filter

import (
	"errors"
	"fmt"
	"net"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type Filter struct {
	loaded atomic.Bool
	objs   filterObjects
	link   link.Link
}

func (f *Filter) LoadFilter(interfaceName string, blockedNames []string) error {
	if f.loaded.Load() {
		return errors.New("filter already loaded")
	}

	if err := loadFilterObjects(&f.objs, nil); err != nil {
		return err
	}

	for _, name := range blockedNames {
		key, err := encodeName(name)
		if err != nil {
			f.objs.Close()
			return fmt.Errorf("%s: %w", name, err)
		}

		if err := f.objs.Blocked.Put(key, uint8(1)); err != nil {
			f.objs.Close()
			return err
		}
	}

	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		f.objs.Close()
		return err
	}

	f.link, err = link.AttachTCX(
		link.TCXOptions{
			Attach:    ebpf.AttachTCXEgress,
			Program:   f.objs.DnsFilter,
			Interface: iface.Index,
		},
	)
	if err != nil {
		f.objs.Close()
		return err
	}

	f.loaded.Store(true)

	return nil
}

func (f *Filter) RingBuffer() *ebpf.Map {
	return f.objs.Events
}

func (f *Filter) Close() error {
	if !f.loaded.CompareAndSwap(true, false) {
		return errors.New("filter is not loaded")
	}
	return errors.Join(f.link.Close(), f.objs.Close())
}

func (f *Filter) Describe() (string, error) {
	info, err := f.objs.DnsFilter.Info()
	if err != nil {
		return "", err
	}

	id, _ := info.ID()
	verifiedInstructions, _ := info.VerifiedInstructions()

	jitedSize, err := info.JitedSize()
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(
		"%s (id %d), %d instructions verified, %d bytes of machine code",
		info.Name,
		id,
		verifiedInstructions,
		jitedSize,
	), nil
}
