package checks

import "strings"

// travelChecks judge the travel setup itself: resolver, sinkhole and relay
// settings belong to the Beryl, and egress through home is only meaningful
// when traffic leaves through the Beryl. On another network their verdicts
// describe that network, so a failure there is not a failure of the setup.
var travelChecks = map[string]bool{
	"egress-ipv4":   true,
	"dns-resolver":  true,
	"dns-sinkhole":  true,
	"private-relay": true,
	"plex-direct":   true,
}

// offBerylNote prefixes the detail of every qualified result.
const offBerylNote = "not on the travel router, so this describes the current network: "

// OffBeryl reports whether a client run is on some other router's network:
// the default gateway is known and it is not the Beryl. A missing default
// route (for example a VPN that splits it) is not treated as off-Beryl,
// because on-beryl already warns about it and nothing is known.
func (n Network) OffBeryl() bool {
	return !n.OnRouter && n.GatewayErr == nil && !n.OnBerylLAN()
}

// QualifyOffBeryl rewrites results for a run that is not behind the Beryl:
// travel-setup failures become warnings, and an egress pass becomes a warning
// too, since at home the home IP proves nothing about the Beryl. Other
// results are left alone; they are true statements about this network.
// It reports whether the run was off the Beryl.
func QualifyOffBeryl(n Network, results []Result) bool {
	if !n.OffBeryl() {
		return false
	}
	for i := range results {
		QualifyResult(&results[i])
	}
	return true
}

// QualifyResult applies the off-Beryl rule to one result. It is idempotent,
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
	if !strings.HasPrefix(r.Detail, offBerylNote) {
		r.Detail = offBerylNote + r.Detail
	}
}

// Verdict is the one-line conclusion of a report, shared by the terminal and
// the web page so both say the same thing.
type Verdict struct {
	Status Status   `json:"status"`
	Title  string   `json:"title"`
	IDs    []string `json:"ids,omitempty"` // the checks that decided it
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

// Verdict summarizes the report. Off the Beryl the headline says so first,
// because nothing else in the report is about the travel setup.
//
// The headline is about protection. Speed is left out: a link too slow for
// 4K is worth a look (the speed block marks it) but protects nothing, and a
// headline that warns for it teaches people to ignore the headline.
func (r Report) Verdict() Verdict {
	var failed, warned []string
	for _, res := range r.Results {
		if res.ID == SpeedID {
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
	case len(failed) > 0:
		return Verdict{Status: Fail, Title: "Not fully protected", IDs: failed}
	case r.OffBeryl:
		return Verdict{Status: Warn, Title: "Not on the travel router", IDs: warned}
	case len(warned) > 0:
		return Verdict{Status: Warn, Title: "Passed with warnings", IDs: warned}
	}
	return Verdict{Status: Pass, Title: "All checks passed"}
}
