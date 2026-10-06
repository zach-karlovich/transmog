//go:build !linux

package platform

import (
	"errors"
	"os"
)

// ErrConntrackOverrun is never returned off Linux; it exists so callers
// compile everywhere.
var ErrConntrackOverrun = errors.New("conntrack events: buffer overrun, some events were lost")

// ConntrackEvents is Linux only; see ctevents_linux.go.
type ConntrackEvents struct{}

// OpenConntrackEvents fails off Linux: there is no conntrack to listen to.
func OpenConntrackEvents() (*ConntrackEvents, error) {
	return nil, errors.New("conntrack events: only on Linux")
}

// ConntrackEventsModuleMissing is false off Linux: there is no module to
// look for.
func ConntrackEventsModuleMissing() bool { return false }

// Next is never reached off Linux.
func (c *ConntrackEvents) Next() ([]Flow, error) { return nil, os.ErrClosed }

// Close is a no-op off Linux.
func (c *ConntrackEvents) Close() error { return nil }
