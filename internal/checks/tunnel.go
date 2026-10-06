package checks

// client-tunnel: is this laptop's own VPN or Tailscale carrying the test
// traffic?
//
// If it is, other results describe the laptop's tunnel, not the router. The
// check asks the routing table which interface and source address would
// carry traffic to each kind of destination (no packets are sent), so an
// installed but idle Tailscale does not count.
//
// A pass proves: public IPv4, public IPv6 and the NAS are all routed through
// a non-tunnel interface. A pass does NOT prove anything about browsers:
// iCloud Private Relay, browser DoH and WebRTC bypass the OS routing that
// this check reads (v1 browser-side checks).

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
)

// Route-lookup destinations. They are only used for routing-table lookups;
// no packet is ever sent to them.
var (
	publicV4Probe = netip.MustParseAddr("9.9.9.9")
	publicV6Probe = v6RouteProbe
)

// ClientTunnel reports client-side tunnels that would taint other results.
type ClientTunnel struct {
	Net Network
	NAS netip.Addr // zero when nas.host is not configured
}

func (ClientTunnel) Info() Info {
	return Info{ID: "client-tunnel", Category: "tunnel", Scope: ScopeClient}
}

// tunnelProbe is one destination and the checks whose results depend on it.
type tunnelProbe struct {
	label  string
	dst    netip.Addr
	taints string
}

func (c ClientTunnel) Run(context.Context) Outcome {
	probes := []tunnelProbe{
		{"internet (IPv4)", publicV4Probe, "egress-ipv4, dns-*, speed"},
		{"internet (IPv6)", publicV6Probe, "egress-ipv6"},
	}
	if c.NAS.IsValid() {
		probes = append(probes, tunnelProbe{"NAS", c.NAS, "nas-ping, plex-identity, acl-blocked"})
	}

	var tainted, clean []string
	for _, p := range probes {
		path := c.Net.PathTo(p.dst)
		switch path.Kind {
		case PathLocalTunnel:
			tainted = append(tainted, fmt.Sprintf("%s goes through this laptop's %s on %s (taints %s)",
				p.label, path.Tunnel, path.Interface, p.taints))
		case PathNone:
			clean = append(clean, p.label+": no route")
		default:
			clean = append(clean, fmt.Sprintf("%s: %s", p.label, orDash(path.Interface)))
		}
	}

	if len(tainted) > 0 {
		return Outcome{Status: Warn, Value: "client tunnel active", Expected: "no client tunnel",
			Detail: "CLIENT-SIDE TUNNEL: " + strings.Join(tainted, "; ") +
				". Those results describe this laptop, not the router. Disconnect the laptop's VPN/Tailscale to test the router."}
	}

	detail := "test traffic uses the LAN (" + strings.Join(clean, "; ") + ")"
	if iface := idleTailscale(c.Net); iface != "" {
		detail += fmt.Sprintf("; note: Tailscale is up on %s but is not carrying test traffic", iface)
	}
	return Outcome{Status: Pass, Value: "none", Expected: "no client tunnel", Detail: detail}
}

// idleTailscale returns the interface holding a tailnet address, if any.
func idleTailscale(n Network) string {
	for _, l := range n.Locals {
		if config.IsTailnet(l.Addr) {
			return l.Interface
		}
	}
	return ""
}
