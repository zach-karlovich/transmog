package platform

import "testing"

// A ppp interface is never called a tunnel, on any system. An L2TP or PPTP
// VPN gets one, but so does a PPPoE line to an internet provider, and
// calling that line a tunnel would let "Protected" be said of traffic that
// goes straight out. An empty name (no interface was found) is not
// classified either.
func TestPPPIsNeverATunnel(t *testing.T) {
	for _, name := range []string{"ppp0", "ppp1", "ppp12", "pppoe-wan", ""} {
		if got := InterfaceKind(name); got != KindUnknown {
			t.Errorf("InterfaceKind(%q) = %q, want it unclassified", name, got)
		}
	}
}

// The unit number is not part of what an interface is: utun4 and utun12
// are the same sort of thing. Only digits at the end are dropped.
func TestInterfaceBase(t *testing.T) {
	cases := []struct{ name, want string }{
		{"utun4", "utun"},
		{"utun12", "utun"},
		{"en0", "en"},
		{"ipsec0", "ipsec"},
		{"pdp_ip0", "pdp_ip"},
		{"wlp3s0", "wlp3s"},
		{"bridge", "bridge"},
		{"", ""},
	}
	for _, c := range cases {
		if got := interfaceBase(c.name); got != c.want {
			t.Errorf("interfaceBase(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}
