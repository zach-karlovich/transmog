package checks

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestPathTo(t *testing.T) {
	mullvad := berylNet()
	mullvad.Locals = append(mullvad.Locals, platform.LocalAddr{Interface: "wg0", Addr: laptopMV})
	mullvad.SourceAddr = routeAll(laptopMV)

	otherVPN := berylNet()
	otherVPN.Locals = append(otherVPN.Locals, platform.LocalAddr{Interface: "utun7", Addr: netip.MustParseAddr("172.16.9.9")})
	otherVPN.SourceAddr = routeAll(netip.MustParseAddr("172.16.9.9"))

	lanOnHotelSubnet := hotelNet()
	lanOnHotelSubnet.Locals = append(lanOnHotelSubnet.Locals, platform.LocalAddr{Interface: "en0", Addr: laptopMV})
	lanOnHotelSubnet.SourceAddr = routeAll(laptopMV) // 10.64/10 on a plain NIC is not Mullvad

	router := hotelNet()
	router.OnRouter = true
	router.Locals = append(router.Locals, platform.LocalAddr{Interface: "tailscale0", Addr: laptopTS})
	router.SourceAddr = routeAll(laptopTS)

	noGW := berylNet()
	noGW.GatewayErr = platform.ErrNoDefaultRoute

	tests := []struct {
		name   string
		net    Network
		kind   PathKind
		tunnel string
	}{
		{"on the Beryl LAN", berylNet(), PathBeryl, ""},
		{"on a hotel network", hotelNet(), PathOther, ""},
		{"laptop Tailscale", tailscaleNet(), PathLocalTunnel, "Tailscale"},
		{"Mullvad app", mullvad, PathLocalTunnel, "Mullvad (likely)"},
		{"other VPN on utun", otherVPN, PathLocalTunnel, "VPN"},
		{"10.64 on a normal NIC is not a tunnel", lanOnHotelSubnet, PathOther, ""},
		{"router's own tailscale0", router, PathBeryl, ""},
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

func TestOnBerylLANRequiresMatchingGateway(t *testing.T) {
	if !berylNet().OnBerylLAN() {
		t.Error("beryl gateway should count")
	}
	if hotelNet().OnBerylLAN() {
		t.Error("hotel gateway must not count")
	}
	n := berylNet()
	n.GatewayErr = platform.ErrNoDefaultRoute
	if n.OnBerylLAN() {
		t.Error("gateway error must not count")
	}
}

func TestGuardOwnGear(t *testing.T) {
	if g := berylNet().guardOwnGear(nasIP); !g.allowed || g.taint != "" {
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
