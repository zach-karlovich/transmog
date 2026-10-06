package checks

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// Network is a snapshot of local routing state, taken once per run and
// shared by every check that needs to know which path traffic takes.
type Network struct {
	Gateway    platform.Gateway
	GatewayErr error
	RouterAddr netip.Addr // configured router_lan_ip
	OnRouter   bool       // running on the router itself (scope router)
	// RouterGuessed: RouterAddr is only this laptop's default gateway
	// (router_lan_ip not set), not known to be the travel router. Nothing
	// is probed through it.
	RouterGuessed bool
	Locals        []platform.LocalAddr
	// SourceAddr is platform.SourceAddr in production.
	SourceAddr func(netip.Addr) (netip.Addr, error)
}

// OnRouterLAN reports whether our default gateway has the router's LAN
// address. By itself that is weak evidence (every GL.iNet router defaults to
// 192.168.8.1); the on-router check adds the MAC comparison.
func (n Network) OnRouterLAN() bool {
	return n.GatewayErr == nil && n.Gateway.IP == n.RouterAddr
}

// PathKind classifies how the kernel would route to a destination.
type PathKind int

const (
	PathNone        PathKind = iota // no route
	PathRouter                      // through the router (its LAN, or its own tailnet interface)
	PathLocalTunnel                 // through a tunnel interface on this machine
	PathOther                       // through some other network: not ours to probe
)

// Path describes the route to one destination.
type Path struct {
	Kind      PathKind
	Source    netip.Addr
	Interface string
	Tunnel    string // for PathLocalTunnel: "Tailscale", "Mullvad (likely)" or "VPN"
	// OnLink is set when dst is on a network this machine is directly
	// attached to: it would be reached without any router, let alone the
	// tailnet (e.g. the home LAN at home, or a hotel LAN that reuses the
	// same private range as a subnet route).
	OnLink bool
}

// mullvadRange is where the Mullvad app assigns WireGuard tunnel addresses.
var mullvadRange = netip.MustParsePrefix("10.64.0.0/10")

// tunnelPrefixes are interface names used by VPN and overlay tunnels on
// macOS and Linux.
var tunnelPrefixes = []string{"utun", "tun", "wg", "tailscale", "ipsec", "ppp", "gpd", "zt"}

func isTunnelInterface(name string) bool {
	for _, p := range tunnelPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// PathTo asks the routing table which source address and interface would be
// used to reach dst. No packets are sent.
func (n Network) PathTo(dst netip.Addr) Path {
	src, err := n.SourceAddr(dst)
	if err != nil {
		return Path{Kind: PathNone}
	}
	p := Path{Source: src, Interface: platform.InterfaceOf(src, n.Locals), OnLink: n.onLink(dst)}

	switch {
	case dst == n.RouterAddr && n.OnRouterLAN():
		p.Kind = PathRouter // the router itself, directly on our LAN
	case p.OnLink && !isTunnelInterface(p.Interface):
		p.Kind = PathOther
	case n.OnRouter && config.IsTailnet(src):
		p.Kind = PathRouter // the router's own tailscale0 is the path we want to test
	case config.IsTailnet(src):
		p.Kind, p.Tunnel = PathLocalTunnel, "Tailscale"
	case mullvadRange.Contains(src) && isTunnelInterface(p.Interface):
		p.Kind, p.Tunnel = PathLocalTunnel, "Mullvad (likely)"
	case isTunnelInterface(p.Interface):
		p.Kind, p.Tunnel = PathLocalTunnel, "VPN"
	case n.OnRouterLAN() && p.Interface == n.Gateway.Interface:
		p.Kind = PathRouter
	default:
		p.Kind = PathOther
	}
	return p
}

// onLink reports whether dst is inside the on-link network of a local
// interface. Loopback never counts: tests and the kernel use it freely.
func (n Network) onLink(dst netip.Addr) bool {
	for _, l := range n.Locals {
		if l.Prefix.IsValid() && !l.Addr.IsLoopback() && l.Prefix.Contains(dst) {
			return true
		}
	}
	return false
}

// probeGate is the verdict on whether a destination may be probed.
type probeGate struct {
	allowed bool
	reason  string // why not, when !allowed
	taint   string // caveat to add to the result, when allowed via a local tunnel
}

// guardOwnGear is the routing half of "only probe our own gear": the route to
// dst must go through the router or through this machine's own Tailscale, and
// dst must not be on a directly attached network. Otherwise 100.64.0.0/10 is
// plain carrier-grade NAT space and 192.168.x is anyone's LAN.
//
// Routing alone is not enough: a router that is not (yet) on the tailnet
// forwards 100.x out of its WAN. admit adds the identity half.
func (n Network) guardOwnGear(dst netip.Addr) probeGate {
	p := n.PathTo(dst)
	switch {
	case p.Kind == PathRouter && n.RouterGuessed:
		return probeGate{reason: fmt.Sprintf(
			"router_lan_ip is not set, so the gateway %s is not known to be your router; refusing to probe %s through it", n.RouterAddr, dst)}
	case p.Kind == PathRouter:
		return probeGate{allowed: true}
	case p.Kind == PathLocalTunnel && p.Tunnel == "Tailscale":
		return probeGate{allowed: true, taint: fmt.Sprintf(
			"tested through this laptop's own Tailscale (%s), NOT the router: result describes the laptop's tailnet node", p.Interface)}
	case p.Kind == PathNone:
		return probeGate{reason: fmt.Sprintf("no route to %s", dst)}
	case p.OnLink:
		return probeGate{reason: fmt.Sprintf(
			"%s is on this machine's local network (%s), so it would not go through the tailnet; refusing to probe",
			dst, orDash(p.Interface))}
	default:
		return probeGate{reason: fmt.Sprintf(
			"route to %s goes via %s, not the router or a tailnet interface; refusing to probe (it could reach the upstream network)",
			dst, orDash(p.Interface))}
	}
}
