//go:build linux

package platform

import (
	"errors"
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
// returns the default route with the lowest metric: the uplink.
//
// A full-tunnel WireGuard interface set up the stock OpenWrt way takes the
// default route for itself and leaves the uplink one host route, to the
// tunnel's endpoint (seen on OpenWrt 25.12). The uplink is then where that
// route goes: the way the tunnel's own packets leave.
func DefaultGateway() (Gateway, error) {
	f, err := os.Open(procRoute)
	if err != nil {
		return Gateway{}, fmt.Errorf("read routing table: %w", err)
	}
	defer f.Close()
	routes, err := parseProcRoutes(f)
	if err != nil {
		return Gateway{}, err
	}
	gw, err := defaultGateway(routes)
	if !errors.Is(err, ErrNoDefaultRoute) {
		return gw, err
	}
	devices, _ := ReadWireGuard() // none, or not readable: no default route
	if gw, ok := tunnelUplink(routes, devices); ok {
		return gw, nil
	}
	return Gateway{}, ErrNoDefaultRoute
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
