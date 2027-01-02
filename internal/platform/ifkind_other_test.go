//go:build !darwin && !linux

package platform

import "testing"

// On a system with no way to ask what an interface is (Windows, for now),
// nothing is classified, whatever its name. Computer mode then says "not
// verified" and never "Protected".
func TestNothingIsClassifiedHere(t *testing.T) {
	for _, name := range []string{"utun4", "ipsec0", "wg0", "tun0", "tailscale0", "en0", "eth0", "wlan0", "Ethernet", "Wi-Fi"} {
		if got := InterfaceKind(name); got != KindUnknown {
			t.Errorf("InterfaceKind(%q) = %q, want it unclassified", name, got)
		}
	}
}
