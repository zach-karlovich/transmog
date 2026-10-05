package checks

import (
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
)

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

// Verdict is the one-line conclusion of a report, shared by the terminal and
// the web page so both say the same thing.
type Verdict struct {
	Status Status   `json:"status"`
	Title  string   `json:"title"`
	IDs    []string `json:"ids,omitempty"` // the checks that decided it
	// Health lists health checks that warned or failed: worth a look,
	// shown in their own block, never in the headline.
	Health []string `json:"health,omitempty"`
}

// status returns the status of one check, or "" when it is not in the report.
func (r Report) status(id string) Status {
	for _, res := range r.Results {
		if res.ID == id {
			return res.Status
		}
	}
	return ""
}

// portal returns the headline when the uplink is blocked, else "".
func (r Report) portal() string {
	for _, res := range r.Results {
		if _, blocked := PortalBlocks(res); blocked {
			if res.Value == PortalPending {
				return "Not protected yet: captive portal"
			}
			return "No internet on the uplink"
		}
	}
	return ""
}

// Verdict summarizes the report. Off the router the headline says so first,
// because nothing else in the report is about the travel setup.
//
// The headline is about protection. Speed is left out: a link too slow for
// 4K is worth a look (the speed block marks it) but protects nothing, and a
// headline that warns for it teaches people to ignore the headline. The
// same goes for health checks (a service down, the NAS asleep, DNS slow):
// they are listed in Verdict.Health, never in the headline.
//
// Direct mode is never "Protected": traffic leaves without the tunnel by
// choice, and someone who just flipped the switch must not read otherwise.
// Its own egress warnings are the mode itself, so they are not listed.
func (r Report) Verdict() Verdict {
	v := r.verdict()
	for _, res := range r.Results {
		if res.ID != SpeedID && res.IsHealth() && (res.Status == Fail || res.Status == Warn) {
			v.Health = append(v.Health, res.ID)
		}
	}
	return v
}

func (r Report) verdict() Verdict {
	direct := r.ExpectedEgress == string(config.ProfileDirect)
	var failed, warned []string
	for _, res := range r.Results {
		if res.ID == SpeedID || res.IsHealth() || (direct && DirectByDesign(res)) {
			continue
		}
		switch res.Status {
		case Fail:
			failed = append(failed, res.ID)
		case Warn:
			warned = append(warned, res.ID)
		}
	}
	switch {
	case r.status("lan-leak") == Fail:
		return Verdict{Status: Fail, Title: "Leak: traffic is leaving outside the tunnel", IDs: failed}
	case r.portal() != "":
		return Verdict{Status: Warn, Title: r.portal(), IDs: append(failed, "captive-portal")}
	case direct && !r.OffRouter:
		v := Verdict{Status: Warn, Title: "Not protected: direct mode", IDs: append(failed, warned...)}
		if len(failed) > 0 {
			v.Status = Fail
		}
		return v
	case len(failed) > 0:
		return Verdict{Status: Fail, Title: "Not fully protected", IDs: failed}
	case r.OffRouter:
		return Verdict{Status: Warn, Title: "Not on the travel router", IDs: warned}
	case r.ExpectedEgress == "unset":
		return Verdict{Status: Warn, Title: "Not verified: no expected profile", IDs: warned}
	case len(warned) > 0:
		return Verdict{Status: Warn, Title: "Protected, with warnings", IDs: warned}
	}
	return Verdict{Status: Pass, Title: "Protected"}
}

// directEgressNote starts the detail of an egress result that is direct
// because direct was asked for.
const directEgressNote = "direct "

// DirectByDesign reports whether a result only restates direct mode (egress
// that is not tunneled), which the direct headline already says.
func DirectByDesign(r Result) bool {
	return r.Status == Warn && strings.HasPrefix(r.Detail, directEgressNote)
}
