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
		State: func(context.Context) platform.TailscaleState {
			return platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Running", PrimaryRoutes: p}, Err: stErr}
		},
		Prefs: func(context.Context) (platform.TailscalePrefs, error) {
			return platform.TailscalePrefs{AdvertiseRoutes: a}, nil
		},
	}.Run(context.Background())
}

func TestTailnetRoutes(t *testing.T) {
	// What the router looks like live: WAN advertised, only the LAN approved.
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
	absent := TailnetRoutes{Net: leakNetwork(), State: func(context.Context) platform.TailscaleState {
		return platform.TailscaleState{Absent: true, Err: errors.New("no socket")}
	}}
	if o := absent.Run(context.Background()); o.Status != Skip {
		t.Fatalf("no tailscaled: got %+v", o)
	}
}

// A hotel handing out a wide subnet that contains the router's LAN does not
// make the approved LAN route a WAN share; a route beyond the LAN still is.
func TestTailnetRoutesWideHotelSubnet(t *testing.T) {
	n := leakNetwork()
	n.Locals[1].Prefix = netip.MustParsePrefix("192.168.0.0/16")
	n.Locals[1].Addr = netip.MustParseAddr("192.168.44.2")
	run := func(approved ...string) Outcome {
		var p []netip.Prefix
		for _, s := range approved {
			p = append(p, netip.MustParsePrefix(s))
		}
		return TailnetRoutes{Net: n,
			State: func(context.Context) platform.TailscaleState {
				return platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Running", PrimaryRoutes: p}}
			},
			Prefs: func(context.Context) (platform.TailscalePrefs, error) { return platform.TailscalePrefs{}, nil },
		}.Run(context.Background())
	}
	if o := run("192.168.8.0/24"); o.Status != Pass {
		t.Fatalf("LAN route inside a wide WAN: got %+v", o)
	}
	if o := run("192.168.8.0/24", "192.168.0.0/16"); o.Status != Fail {
		t.Fatalf("the WAN itself approved: got %+v", o)
	}
}
