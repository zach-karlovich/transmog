package checks

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/zach-karlovich/transmog/internal/platform"
)

func runRoutes(approved, advertised []string, stErr error) Outcome {
	var p, a []netip.Prefix
	for _, s := range approved {
		p = append(p, netip.MustParsePrefix(s))
	}
	for _, s := range advertised {
		a = append(a, netip.MustParsePrefix(s))
	}
	return TailnetRoutes{
		Net: leakNetwork(),
		Status: func(context.Context) (platform.TailscaleStatus, error) {
			return platform.TailscaleStatus{BackendState: "Running", PrimaryRoutes: p}, stErr
		},
		Prefs: func(context.Context) (platform.TailscalePrefs, error) {
			return platform.TailscalePrefs{AdvertiseRoutes: a}, nil
		},
	}.Run(context.Background())
}

func TestTailnetRoutes(t *testing.T) {
	// What the Beryl looks like live: WAN advertised, only the LAN approved.
	o := runRoutes([]string{"192.168.8.0/24"}, []string{"192.168.8.0/24", "172.20.10.0/28"}, nil)
	if o.Status != Pass || o.Detail == "" {
		t.Fatalf("got %+v", o)
	}
	o = runRoutes([]string{"192.168.8.0/24", "172.20.10.0/28"}, nil, nil)
	if o.Status != Fail || o.Value != "WAN shared: 172.20.10.0/28" {
		t.Fatalf("approved WAN: got %+v", o)
	}
	if o := runRoutes(nil, nil, errors.New("no socket")); o.Status != Warn {
		t.Fatalf("unreadable: got %+v", o)
	}
}
