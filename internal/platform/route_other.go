//go:build !darwin && !linux

package platform

import (
	"errors"
	"net"
	"net/netip"
)

var errUnsupported = errors.New("route lookup not supported on this OS")

// DefaultGateway is not implemented on this OS.
func DefaultGateway() (Gateway, error) { return Gateway{}, errUnsupported }

// NeighborMAC is not implemented on this OS.
func NeighborMAC(netip.Addr) (net.HardwareAddr, error) { return nil, errUnsupported }

// IsRouter is always false on this OS.
func IsRouter() bool { return false }
