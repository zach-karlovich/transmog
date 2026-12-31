package checks

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestPathTo(t *testing.T) {
	mullvad := lanNet()
	mullvad.Locals = append(mullvad.Locals, platform.LocalAddr{Interface: "wg0", Addr: laptopMV})
	mullvad.SourceAddr = routeAll(laptopMV)

	otherVPN := lanNet()
	otherVPN.Locals = append(otherVPN.Locals, platform.LocalAddr{Interface: "utun7", Addr: netip.MustParseAddr("172.16.9.9")})
	otherVPN.SourceAddr = routeAll(netip.MustParseAddr("172.16.9.9"))

	lanOnHotelSubnet := hotelNet()
	lanOnHotelSubnet.Locals = append(lanOnHotelSubnet.Locals, platform.LocalAddr{Interface: "en0", Addr: laptopMV})
	lanOnHotelSubnet.SourceAddr = routeAll(laptopMV) // 10.64/10 on a plain NIC is not Mullvad

	router := hotelNet()
	router.OnRouter = true
	router.Locals = append(router.Locals, platform.LocalAddr{Interface: "tailscale0", Addr: laptopTS})
	router.SourceAddr = routeAll(laptopTS)

	// Carrier-grade NAT hands out 100.64.0.0/10 too: a cellular uplink on
	// the router with Tailscale down, and a laptop on a phone hotspot. The
	// same holds on a PPP link, which is a tunnel but not Tailscale's.
	cgnat := netip.MustParseAddr("100.64.0.77")
	routerOnCGNAT := hotelNet()
	routerOnCGNAT.OnRouter = true
	routerOnCGNAT.Locals = append(routerOnCGNAT.Locals, platform.LocalAddr{Interface: "wwan0", Addr: cgnat})
	routerOnCGNAT.SourceAddr = routeAll(cgnat)
	laptopOnCGNAT := hotelNet()
	laptopOnCGNAT.Locals = append(laptopOnCGNAT.Locals, platform.LocalAddr{Interface: "en1", Addr: cgnat})
	laptopOnCGNAT.SourceAddr = routeAll(cgnat)
	routerOnPPP := hotelNet()
	routerOnPPP.OnRouter = true
	routerOnPPP.Locals = append(routerOnPPP.Locals, platform.LocalAddr{Interface: "ppp0", Addr: cgnat})
	routerOnPPP.SourceAddr = routeAll(cgnat)
	for name, n := range map[string]Network{"router": routerOnCGNAT, "laptop": laptopOnCGNAT, "router on PPP": routerOnPPP} {
		if g := n.guardOwnGear(nasIP); g.allowed || !strings.Contains(g.reason, "refusing to probe") {
			t.Errorf("%s with a carrier-NAT address on a plain interface: probe allowed (%+v)", name, g)
		}
	}

	noGW := lanNet()
	noGW.GatewayErr = platform.ErrNoDefaultRoute

	tests := []struct {
		name   string
		net    Network
		kind   PathKind
		tunnel string
	}{
		{"on the router LAN", lanNet(), PathRouter, ""},
		{"on a hotel network", hotelNet(), PathOther, ""},
		{"laptop Tailscale", tailscaleNet(), PathLocalTunnel, "Tailscale"},
		{"Mullvad app", mullvad, PathLocalTunnel, "Mullvad (likely)"},
		{"other VPN on utun", otherVPN, PathLocalTunnel, "VPN"},
		{"10.64 on a normal NIC is not a tunnel", lanOnHotelSubnet, PathOther, ""},
		{"router's own tailscale0", router, PathRouter, ""},
		{"router with a carrier-NAT uplink address", routerOnCGNAT, PathOther, ""},
		{"laptop with a carrier-NAT hotspot address", laptopOnCGNAT, PathOther, ""},
		{"no route", Network{SourceAddr: noRoute}, PathNone, ""},
		{"gateway unknown", noGW, PathOther, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.net.PathTo(nasIP)
			if p.Kind != tt.kind || p.Tunnel != tt.tunnel {
				t.Fatalf("got kind=%d tunnel=%q, want kind=%d tunnel=%q", p.Kind, p.Tunnel, tt.kind, tt.tunnel)
			}
		})
	}
}

func TestOnRouterLANRequiresMatchingGateway(t *testing.T) {
	if !lanNet().OnRouterLAN() {
		t.Error("beryl gateway should count")
	}
	if hotelNet().OnRouterLAN() {
		t.Error("hotel gateway must not count")
	}
	n := lanNet()
	n.GatewayErr = platform.ErrNoDefaultRoute
	if n.OnRouterLAN() {
		t.Error("gateway error must not count")
	}
}

func TestGuardOwnGear(t *testing.T) {
	if g := lanNet().guardOwnGear(nasIP); !g.allowed || g.taint != "" {
		t.Errorf("beryl path: %+v", g)
	}
	if g := tailscaleNet().guardOwnGear(nasIP); !g.allowed || !strings.Contains(g.taint, "NOT the router") {
		t.Errorf("laptop tailscale must be allowed but tainted: %+v", g)
	}
	// The core safety rule: on a foreign network, 100.64/10 may be someone
	// else's CGNAT host, so we refuse to probe it.
	if g := hotelNet().guardOwnGear(nasIP); g.allowed || !strings.Contains(g.reason, "refusing to probe") {
		t.Errorf("hotel path must be refused: %+v", g)
	}
	if g := (Network{SourceAddr: noRoute}).guardOwnGear(nasIP); g.allowed {
		t.Errorf("no route must be refused: %+v", g)
	}
}
