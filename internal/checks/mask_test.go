package checks

import "testing"

func TestMaskPublicIPs(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":                              "203.0.x.x",
		"home 203.0.113.10 via 192.168.8.1":        "home 203.0.x.x via 192.168.8.1", // LAN addresses stay
		"egress 8.8.8.8, tailnet 100.64.0.20":      "egress 8.8.x.x, tailnet 100.64.0.20",
		"v6 2606:4700:4700::1111 and fd7a:115c::1": "v6 2606:4700:x and fd7a:115c::1",
		"version 1.43.3.10896":                     "version 1.43.3.10896",
		// A prefix ends in "::", where the old pattern found no boundary.
		"none, or inside 2001:db8:1::/48":      "none, or inside 2001:db8:x/48",
		"inside 2001:db8:1::/48.":              "inside 2001:db8:x/48.",
		"prefix 2001:db8:: is public":          "prefix 2001:db8:x is public",
		"at 2001:db8::1: next":                 "at 2001:db8:x: next",
		"[2001:db8::1]:443 and 203.0.113.7:53": "[2001:db8:x]:443 and 203.0.x.x:53",
		// Not addresses: a time, a MAC, a ULA prefix.
		"leak at 17:32:05, aa:bb:cc:dd:ee:ff": "leak at 17:32:05, aa:bb:cc:dd:ee:ff",
		"tailnet fd7a:115c:a1e0::/48":         "tailnet fd7a:115c:a1e0::/48",
	} {
		if got := MaskPublicIPs(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// The resolver's value carries its reverse name, which for a home
// connection embeds the address: masking drops the name.
func TestMaskResultDropsTheResolverName(t *testing.T) {
	r := Result{ID: "dns-resolver", Value: "203.0.113.7 (c-203-0-113-7.hsd1.example.net)"}
	MaskResult(&r)
	if r.Value != "203.0.x.x" {
		t.Fatalf("got %q", r.Value)
	}
	other := Result{ID: "egress-ipv4", Value: "203.0.113.7 (home)"}
	MaskResult(&other)
	if other.Value != "203.0.x.x (home)" {
		t.Fatalf("other checks keep their value: %q", other.Value)
	}
}
