//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// nfnlgrpConntrackNew is the multicast group for new connections.
const nfnlgrpConntrackNew = 1

// ErrConntrackOverrun means the kernel dropped events because the socket
// buffer was full: the table should be read in full to catch up.
var ErrConntrackOverrun = errors.New("conntrack events: buffer overrun, some events were lost")

// ConntrackEvents is a subscription to the kernel's new-connection events.
// Opening it needs CAP_NET_ADMIN (root on the router); elsewhere it fails
// and the caller falls back to reading the table.
type ConntrackEvents struct {
	f   *os.File
	buf []byte
}

// OpenConntrackEvents subscribes to NFNLGRP_CONNTRACK_NEW.
func OpenConntrackEvents() (*ConntrackEvents, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("conntrack events: socket: %w", err)
	}
	// A burst of connections (a page load, a scan) can outrun a small
	// buffer; ask for a larger one, and accept what the kernel allows.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1 << (nfnlgrpConntrackNew - 1)}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("conntrack events: subscribe: %w", err)
	}
	// os.File puts the descriptor on the runtime poller: Next blocks
	// without a thread, and Close wakes it.
	return &ConntrackEvents{f: os.NewFile(uintptr(fd), "nfnetlink-conntrack"), buf: make([]byte, 64<<10)}, nil
}

// Next blocks for the next datagram and returns the new connections in it.
// ErrConntrackOverrun says events were lost since the last call; the
// subscription is still good. After Close it returns os.ErrClosed.
func (c *ConntrackEvents) Next() ([]Flow, error) {
	n, err := c.f.Read(c.buf)
	switch {
	case errors.Is(err, syscall.ENOBUFS):
		return nil, ErrConntrackOverrun
	case errors.Is(err, os.ErrClosed):
		return nil, os.ErrClosed
	case err != nil:
		return nil, fmt.Errorf("conntrack events: %w", err)
	}
	return ParseConntrackEvents(c.buf[:n])
}

// Close ends the subscription and wakes a blocked Next.
func (c *ConntrackEvents) Close() error { return c.f.Close() }
