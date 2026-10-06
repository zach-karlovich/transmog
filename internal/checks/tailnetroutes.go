package checks

// tailnet-routes: does the router share the hotel network with the tailnet?
//
// When an exit node is set, GL's Tailscale script advertises the LAN and
// every WAN subnet (fw 4.8.1). Advertising is harmless; approval is not: an
// approved WAN route lets tailnet peers reach the hotel network through the
// router, and makes the router a relay into whatever network it is plugged into.
//
// A pass proves: tailscaled is running and answered (positive control), and
// no approved route of this node overlaps the current WAN subnet. Without
// tailscaled on the system the check skips.
//
// A pass does NOT prove: what the ACL allows toward the approved LAN route
// (tailnet peers reaching LAN devices), which only the policy file shows.

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// TailnetRoutes compares approved subnet routes with the WAN.
type TailnetRoutes struct {
	Net Network
	// State returns the run's tailscaled snapshot; Prefs is the LocalAPI
	// prefs reader in production.
	State func(context.Context) platform.TailscaleState
	Prefs func(context.Context) (platform.TailscalePrefs, error)
}

func (TailnetRoutes) Info() Info {
	return Info{ID: "tailnet-routes", Category: "tailnet", Scope: ScopeRouter}
}

func (c TailnetRoutes) Run(ctx context.Context) Outcome {
	const expected = "no approved route into the WAN"
	ts := c.State(ctx)
	st := ts.Status
	switch {
	case ts.Absent:
		return skipped("Tailscale is not installed")
	case ts.Err != nil:
		return Outcome{Status: Warn, Value: "tailscaled unreadable", Expected: expected, Detail: ts.Err.Error()}
	}
	if !st.Running() {
		return Outcome{Status: Warn, Value: "tailscale " + strings.ToLower(orDash(st.BackendState)), Expected: expected,
			Detail: "tailscaled is not running, so its approved routes are unknown"}
	}

	var wan []netip.Prefix
	for _, l := range c.Net.Locals {
		if l.Interface == c.Net.Gateway.Interface && l.Addr.Is4() {
			wan = append(wan, l.Prefix)
		}
	}
	overlapsWAN := func(p netip.Prefix) bool {
		for _, w := range wan {
			if p.Overlaps(w) {
				return true
			}
		}
		return false
	}

	// The router's own LAN route is expected (tailnet peers reach LAN
	// devices through it), even when a wide hotel subnet happens to
	// contain it: only a route beyond the LAN shares the hotel network.
	inLAN := func(p netip.Prefix) bool {
		for _, l := range LANInterfaces(c.Net) {
			if l.Prefix.Masked().Bits() <= p.Bits() && l.Prefix.Masked().Contains(p.Addr()) {
				return true
			}
		}
		return false
	}

	var bad, notes []string
	approved := map[netip.Prefix]bool{}
	for _, r := range st.PrimaryRoutes {
		approved[r] = true
		if overlapsWAN(r) && !inLAN(r) {
			bad = append(bad, r.String())
		}
	}
	if p, err := c.Prefs(ctx); err == nil {
		for _, r := range p.AdvertiseRoutes {
			if !approved[r] && overlapsWAN(r) {
				notes = append(notes, fmt.Sprintf("%s (the WAN) is advertised by GL but not approved; keep it unapproved and out of autoApprovers", r))
			}
		}
	}
	if len(wan) == 0 {
		notes = append(notes, "WAN subnet unknown (no default route); only the approved list was read")
	}
	if len(st.PrimaryRoutes) > 0 {
		var list []string
		for _, r := range st.PrimaryRoutes {
			list = append(list, r.String())
		}
		notes = append(notes, "approved: "+strings.Join(list, ", "))
	}

	if len(bad) > 0 {
		return Outcome{Status: Fail, Value: "WAN shared: " + strings.Join(bad, ", "), Expected: expected,
			Detail: strings.Join(append([]string{"tailnet peers can reach the hotel network through the router; remove the approval in the Tailscale admin console"}, notes...), "; ")}
	}
	return Outcome{Status: Pass, Value: "WAN not shared", Expected: expected, Detail: strings.Join(notes, "; ")}
}
