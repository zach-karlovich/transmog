package checks

// Tests for the client-scope checks: on-beryl, client-tunnel, dns-path.

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/platform"
)

var berylMAC = net.HardwareAddr{0x94, 0x83, 0xc4, 0x01, 0x02, 0x03}

func macIs(mac net.HardwareAddr) func(netip.Addr) (net.HardwareAddr, error) {
	return func(netip.Addr) (net.HardwareAddr, error) { return mac, nil }
}

func TestOnBeryl(t *testing.T) {
	noGW := berylNet()
	noGW.GatewayErr = platform.ErrNoDefaultRoute

	tests := []struct {
		name      string
		net       Network
		configMAC string
		neighbor  func(netip.Addr) (net.HardwareAddr, error)
		want      Status
		detail    string
	}{
		{"ip and mac match", berylNet(), "94:83:c4:01:02:03", macIs(berylMAC), Pass, "IP and MAC match"},
		{"mac match is case-insensitive", berylNet(), "94:83:C4:01:02:03", macIs(berylMAC), Pass, "IP and MAC match"},
		{"another GL.iNet router", berylNet(), "94:83:c4:01:02:03",
			macIs(net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}), Fail, "another router"},
		{"mac not configured", berylNet(), "", macIs(berylMAC), Warn, "set router_mac to \"94:83:c4:01:02:03\""},
		{"mac unreadable", berylNet(), "94:83:c4:01:02:03", macIs(nil), Warn, "unverified"},
		{"incomplete entry (all zeros)", berylNet(), "00:00:00:00:00:00",
			macIs(net.HardwareAddr{0, 0, 0, 0, 0, 0}), Warn, "unverified"},
		{"arp error", berylNet(), "94:83:c4:01:02:03",
			func(netip.Addr) (net.HardwareAddr, error) { return nil, errors.New("denied") }, Warn, "unverified"},
		{"different gateway", hotelNet(), "", macIs(berylMAC), Warn, "not on the travel router"},
		{"no default route", noGW, "", macIs(berylMAC), Warn, "no IPv4 default route"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := OnBeryl{Net: tt.net, RouterMAC: tt.configMAC, NeighborMAC: tt.neighbor}
			got := c.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q, want %s containing %q", got.Status, got.Detail, tt.want, tt.detail)
			}
		})
	}
}

// When the ARP entry is missing, the check nudges the gateway once and
// retries, and only ever nudges the gateway itself.
func TestOnBerylNudgesOnlyTheGateway(t *testing.T) {
	calls := 0
	var nudged []netip.Addr
	c := OnBeryl{
		Net:       berylNet(),
		RouterMAC: "94:83:c4:01:02:03",
		NeighborMAC: func(netip.Addr) (net.HardwareAddr, error) {
			calls++
			if calls == 1 {
				return nil, nil
			}
			return berylMAC, nil
		},
		Nudge: func(a netip.Addr) { nudged = append(nudged, a) },
	}
	if got := c.Run(context.Background()); got.Status != Pass {
		t.Fatalf("got %+v", got)
	}
	if len(nudged) != 1 || nudged[0] != routerIP {
		t.Fatalf("nudged %v, want exactly the gateway", nudged)
	}
}

func TestClientTunnel(t *testing.T) {
	tests := []struct {
		name   string
		c      ClientTunnel
		want   Status
		detail string
	}{
		{"clean LAN", ClientTunnel{Net: berylNet(), NAS: nasIP}, Pass, "uses the LAN"},
		{"laptop Tailscale routes everything", ClientTunnel{Net: tailscaleNet(), NAS: nasIP}, Warn, "nas-ping, plex-identity, acl-blocked"},
		{"no routes at all", ClientTunnel{Net: Network{SourceAddr: noRoute}}, Pass, "no route"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.c.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q", got.Status, got.Detail)
			}
		})
	}
}

// Tailscale installed and up, but only carrying tailnet routes, while the
// internet goes via the LAN: the NAS result is tainted, egress is not.
func TestClientTunnelSplitRouting(t *testing.T) {
	n := tailscaleNet()
	n.SourceAddr = func(dst netip.Addr) (netip.Addr, error) {
		if dst == nasIP {
			return laptopTS, nil
		}
		return laptopLAN, nil
	}
	got := ClientTunnel{Net: n, NAS: nasIP}.Run(context.Background())
	if got.Status != Warn || !strings.Contains(got.Detail, "NAS goes through") || strings.Contains(got.Detail, "egress-ipv4") {
		t.Fatalf("got %s %q", got.Status, got.Detail)
	}
}

func TestClientTunnelIdleTailscaleIsANote(t *testing.T) {
	n := tailscaleNet()
	n.SourceAddr = routeAll(laptopLAN)
	got := ClientTunnel{Net: n, NAS: nasIP}.Run(context.Background())
	if got.Status != Pass || !strings.Contains(got.Detail, "Tailscale is up on utun4") {
		t.Fatalf("got %s %q", got.Status, got.Detail)
	}
}

func resolvConf(content string) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(content)), nil }
}

func TestDNSPath(t *testing.T) {
	tests := []struct {
		name, conf string
		want       Status
	}{
		{"beryl only", "# comment\nsearch lan\nnameserver 192.168.8.1\n", Pass},
		{"hotel resolver", "nameserver 10.20.0.1\n", Warn},
		{"beryl plus another", "nameserver 192.168.8.1\nnameserver 1.1.1.1\n", Warn},
		{"laptop tailscale dns", "nameserver 100.100.100.100\n", Warn},
		{"empty", "search lan\n", Warn},
		{"zone suffix stripped", "nameserver fe80::1%en0\n", Warn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DNSPath{Router: routerIP, ReadResolvConf: resolvConf(tt.conf)}.Run(context.Background())
			if got.Status != tt.want {
				t.Fatalf("got %s %q (value %q)", got.Status, got.Detail, got.Value)
			}
		})
	}
	unreadable := DNSPath{Router: routerIP, ReadResolvConf: func() (io.ReadCloser, error) { return nil, errors.New("denied") }}
	if got := unreadable.Run(context.Background()); got.Status != Warn {
		t.Fatalf("unreadable: got %s", got.Status)
	}
}
