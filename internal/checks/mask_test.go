package checks

import "testing"

func TestMaskPublicIPs(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":                              "203.0.x.x",
		"home 203.0.113.10 via 192.168.8.1":        "home 203.0.x.x via 192.168.8.1", // LAN addresses stay
		"egress 8.8.8.8, tailnet 100.64.0.20":      "egress 8.8.x.x, tailnet 100.64.0.20",
		"v6 2606:4700:4700::1111 and fd7a:115c::1": "v6 2606:4700:x and fd7a:115c::1",
		"version 1.43.3.10896":                     "version 1.43.3.10896",
	} {
		if got := MaskPublicIPs(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
