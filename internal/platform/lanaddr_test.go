package platform

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLANAddrFromUCI(t *testing.T) {
	cases := map[string]string{
		"config interface 'lan'\n\toption ipaddr '192.168.50.1'\n":                          "192.168.50.1",
		"config interface 'lan'\n\toption ipaddr '192.168.50.1/24'\n":                       "192.168.50.1",
		"config interface 'lan'\n\tlist ipaddr 'fd00::1/64'\n\tlist ipaddr '10.0.0.1/24'\n": "10.0.0.1",
		"config interface 'wan'\n\toption ipaddr '192.168.50.1'\n":                          "",
	}
	for doc, want := range cases {
		sections, err := ParseUCI(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		a, ok := lanAddrFromUCI(sections)
		if want == "" {
			if ok {
				t.Errorf("%q: got %v, want none", doc, a)
			}
			continue
		}
		if !ok || a != netip.MustParseAddr(want) {
			t.Errorf("%q: got %v %v, want %s", doc, a, ok, want)
		}
	}
}
