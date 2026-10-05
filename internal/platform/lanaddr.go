package platform

// Where the router's LAN is. OpenWrt names the LAN bridge br-lan and keeps
// its address in /etc/config/network (network.lan.ipaddr). No build tag:
// the parser is tested on every development platform.

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

// LANBridge is the OpenWrt LAN bridge.
const LANBridge = "br-lan"

// RouterLANAddr returns the router's own LAN address and where it was
// found: the first IPv4 address of br-lan, else network.lan.ipaddr. Only
// meaningful on the router.
func RouterLANAddr() (netip.Addr, string, error) {
	if ifc, err := net.InterfaceByName(LANBridge); err == nil {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
					return p.Addr(), LANBridge, nil
				}
			}
		}
	}
	sections, err := ReadUCI("network")
	if err != nil {
		return netip.Addr{}, "", err
	}
	if a, ok := lanAddrFromUCI(sections); ok {
		return a, "network.lan.ipaddr", nil
	}
	return netip.Addr{}, "", errors.New("no LAN address on br-lan or in network.lan.ipaddr")
}

// lanAddrFromUCI reads network.lan.ipaddr: an address, an address with a
// prefix length, or a list of either. The first IPv4 one wins.
func lanAddrFromUCI(sections []UCISection) (netip.Addr, bool) {
	for _, s := range sections {
		if s.Type != "interface" || s.Name != "lan" {
			continue
		}
		for _, v := range s.Options["ipaddr"] {
			for _, f := range strings.Fields(v) {
				f, _, _ = strings.Cut(f, "/")
				if a, err := netip.ParseAddr(f); err == nil && a.Is4() {
					return a, true
				}
			}
		}
	}
	return netip.Addr{}, false
}
