//go:build linux

package platform

import (
	"fmt"
	"net"
	"net/netip"
	"os"
)

const (
	procRoute      = "/proc/net/route"
	procARP        = "/proc/net/arp"
	openwrtRelease = "/etc/openwrt_release"
)

// DefaultGateway reads /proc/net/route (the kernel's IPv4 FIB, as text) and
// returns the default route with the lowest metric.
func DefaultGateway() (Gateway, error) {
	f, err := os.Open(procRoute)
	if err != nil {
		return Gateway{}, fmt.Errorf("read routing table: %w", err)
	}
	defer f.Close()
	return parseProcRoute(f)
}

// NeighborMAC returns the link-layer address in the ARP table for ip. An
// empty result with a nil error means there is no complete entry.
func NeighborMAC(ip netip.Addr) (net.HardwareAddr, error) {
	f, err := os.Open(procARP)
	if err != nil {
		return nil, fmt.Errorf("read ARP table: %w", err)
	}
	defer f.Close()
	return parseProcARP(f, ip)
}

// IsRouter reports whether this host is the OpenWrt router.
func IsRouter() bool {
	_, err := os.Stat(openwrtRelease)
	return err == nil
}
