//go:build darwin

package platform

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// DefaultGateway reads the kernel routing table (sysctl NET_RT_DUMP) and
// returns the unscoped IPv4 default route.
//
// Interface-scoped defaults (RTF_IFSCOPE) are skipped: macOS installs one per
// active interface, but only the unscoped route carries ordinary traffic.
func DefaultGateway() (Gateway, error) {
	msgs, err := fetchRoutes(route.RIBTypeRoute, 0)
	if err != nil {
		return Gateway{}, err
	}
	for _, m := range msgs {
		const want = syscall.RTF_UP | syscall.RTF_GATEWAY
		if m.Flags&want != want || m.Flags&syscall.RTF_IFSCOPE != 0 {
			continue
		}
		dst, ok := inet4(m.Addrs, syscall.RTAX_DST)
		if !ok || !dst.IsUnspecified() {
			continue
		}
		gw, ok := inet4(m.Addrs, syscall.RTAX_GATEWAY)
		if !ok {
			continue // default via an interface without a next hop (point-to-point)
		}
		name := ""
		if ifc, err := net.InterfaceByIndex(m.Index); err == nil {
			name = ifc.Name
		}
		return Gateway{IP: gw, Interface: name}, nil
	}
	return Gateway{}, ErrNoDefaultRoute
}

// NeighborMAC returns the link-layer address the kernel has cached for ip
// (the ARP table: routes flagged RTF_LLINFO). An empty result with a nil
// error means there is no complete entry.
func NeighborMAC(ip netip.Addr) (net.HardwareAddr, error) {
	msgs, err := fetchRoutes(route.RIBType(syscall.NET_RT_FLAGS), syscall.RTF_LLINFO)
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		dst, ok := inet4(m.Addrs, syscall.RTAX_DST)
		if !ok || dst != ip {
			continue
		}
		if link, ok := m.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr); ok && len(link.Addr) == 6 {
			return net.HardwareAddr(link.Addr), nil
		}
	}
	return nil, nil
}

// IsRouter reports whether this host is the OpenWrt router. Never on macOS.
func IsRouter() bool { return false }

func fetchRoutes(typ route.RIBType, arg int) ([]*route.RouteMessage, error) {
	rib, err := route.FetchRIB(syscall.AF_INET, typ, arg)
	if err != nil {
		return nil, fmt.Errorf("read routing table: %w", err)
	}
	parsed, err := route.ParseRIB(typ, rib)
	if err != nil {
		return nil, fmt.Errorf("parse routing table: %w", err)
	}
	var out []*route.RouteMessage
	for _, m := range parsed {
		if rm, ok := m.(*route.RouteMessage); ok {
			out = append(out, rm)
		}
	}
	return out, nil
}

// inet4 returns the IPv4 address at index i of a route message's address
// list, if present.
func inet4(addrs []route.Addr, i int) (netip.Addr, bool) {
	if i >= len(addrs) {
		return netip.Addr{}, false
	}
	a, ok := addrs[i].(*route.Inet4Addr)
	if !ok {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(a.IP), true
}
