package platform

import "testing"

// Binding the page leans on the strict check: on the router, another VPN's
// interface is never taken for Tailscale's.
func TestInterfaceKinds(t *testing.T) {
	cases := []struct {
		goos, name     string
		tailscale, vpn bool
	}{
		{"linux", "tailscale0", true, true},
		{"linux", "utun3", false, true},
		{"linux", "wg0", false, true},
		{"linux", "tun0", false, true},
		{"linux", "wgclient1", false, true},
		{"linux", "ovpnclient1", false, true},
		{"linux", "br-lan", false, false},
		{"darwin", "utun3", true, true},
		{"darwin", "tailscale0", true, true},
		{"darwin", "en0", false, false},
		{"darwin", "ipsec0", false, true},
	}
	for _, c := range cases {
		if got := isTailscaleInterface(c.goos, c.name); got != c.tailscale {
			t.Errorf("%s %s: tailscale %v", c.goos, c.name, got)
		}
		if got := IsTunnelInterface(c.name); got != c.vpn {
			t.Errorf("%s: tunnel %v", c.name, got)
		}
	}
}
