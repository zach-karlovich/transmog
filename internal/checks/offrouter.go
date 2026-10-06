package checks

import "strings"

// travelChecks judge the travel setup itself: resolver, sinkhole and relay
// settings belong to the router, and egress through home is only meaningful
// when traffic leaves through the router. On another network their verdicts
// describe that network, so a failure there is not a failure of the setup.
var travelChecks = map[string]bool{
	"egress-ipv4":   true,
	"dns-resolver":  true,
	"dns-sinkhole":  true,
	"private-relay": true,
	"plex-direct":   true,
}

// offRouterNote prefixes the detail of every qualified result.
const offRouterNote = "not on the travel router, so this describes the current network: "

// OffRouter reports whether a client run is on some other router's network:
// the default gateway is known and it is not the router. A missing default
// route (for example a VPN that splits it) is not treated as off-router,
// because on-router already warns about it and nothing is known.
func (n Network) OffRouter() bool {
	return !n.OnRouter && n.GatewayErr == nil && !n.OnRouterLAN()
}

// QualifyOffRouter rewrites results for a run that is not behind the router:
// travel-setup failures become warnings, and an egress pass becomes a warning
// too, since at home the home IP proves nothing about the router. Other
// results are left alone; they are true statements about this network.
// It reports whether the run was off the router.
func QualifyOffRouter(n Network, results []Result) bool {
	if !n.OffRouter() {
		return false
	}
	for i := range results {
		QualifyResult(&results[i])
	}
	return true
}

// QualifyResult applies the off-router rule to one result. It is idempotent,
// so live progress can qualify each result as it arrives and the final
// pass over the report changes nothing further.
func QualifyResult(r *Result) {
	if !travelChecks[r.ID] {
		return
	}
	switch {
	case r.Status == Fail:
		r.Status = Warn
	case r.Status == Pass && r.ID == "egress-ipv4":
		r.Status = Warn
	default:
		return
	}
	if !strings.HasPrefix(r.Detail, offRouterNote) {
		r.Detail = offRouterNote + r.Detail
	}
}
