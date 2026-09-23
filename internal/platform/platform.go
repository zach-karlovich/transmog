// Package platform answers questions about the local host's network state:
// the default gateway and its MAC, which local address the kernel would use
// to reach a destination, and ICMP ping. Everything is done natively in Go;
// no `route`, `ip` or `arp` output is parsed.
//
// OS-specific code lives in files with build tags (_darwin.go, _linux.go).
package platform

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Gateway is the IPv4 default route.
type Gateway struct {
	IP        netip.Addr
	Interface string
}

// ErrNoDefaultRoute means the routing table has no usable IPv4 default route.
var ErrNoDefaultRoute = errors.New("no IPv4 default route")

// discardPort is the port used for route lookups via a connected UDP socket.
// Connecting a UDP socket sends no packets, so the port is never contacted.
const discardPort = 9

// SourceAddr returns the local address the kernel would use as the source
// when sending to dst. It is a pure routing-table lookup: connecting a UDP
// socket selects a route and source address without sending anything.
//
// An error (typically "network is unreachable") means there is no route.
func SourceAddr(dst netip.Addr) (netip.Addr, error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, discardPort)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("route lookup for %s: %w", dst, err)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	return local.Unmap().WithZone(""), nil
}

// LocalAddr is one address assigned to one local interface.
type LocalAddr struct {
	Interface string
	Addr      netip.Addr
	// Prefix is the on-link network (address plus netmask). Destinations
	// inside it are reached directly on this interface, without a router.
	Prefix netip.Prefix
}

// LocalAddrs lists every address on every interface that is up.
func LocalAddrs() ([]LocalAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var out []LocalAddr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", ifc.Name, err)
		}
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue // not an IP address (should not happen on darwin/linux)
			}
			out = append(out, LocalAddr{Interface: ifc.Name, Addr: prefix.Addr(), Prefix: prefix.Masked()})
		}
	}
	return out, nil
}

// InterfaceOf returns the name of the local interface that holds addr, or ""
// if no interface has it.
func InterfaceOf(addr netip.Addr, locals []LocalAddr) string {
	for _, l := range locals {
		if l.Addr == addr {
			return l.Interface
		}
	}
	return ""
}

// NudgeNeighbor sends one byte to the discard port of ip so the kernel
// resolves its MAC address into the neighbor (ARP) table. Callers must only
// pass the default gateway, which is already receiving all our traffic.
func NudgeNeighbor(ip netip.Addr) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, discardPort)))
	if err != nil {
		return
	}
	conn.Write([]byte{0})
	conn.Close()
	time.Sleep(neighborSettle)
}

// neighborSettle gives ARP time to complete after NudgeNeighbor.
const neighborSettle = 50 * time.Millisecond
