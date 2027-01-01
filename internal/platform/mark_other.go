//go:build !linux

package platform

import (
	"errors"
	"fmt"
	"syscall"
)

// TailscaleBypassMark matches the Linux value; unused elsewhere.
const TailscaleBypassMark = 0x80000

// MarkControl is a no-op outside Linux, which has no firewall marks.
func MarkControl(uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}

// BindControl fails every connection outside Linux: only the router binds
// probes to an interface, and a probe that was meant to be bound must never
// leave some other way.
func BindControl(dev string) func(network, address string, c syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return fmt.Errorf("bind to %s: %w", dev, errors.ErrUnsupported)
	}
}
