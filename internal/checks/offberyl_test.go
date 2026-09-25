package checks

import (
	"errors"
	"strings"
	"testing"
)

func offBerylResults() []Result {
	return []Result{
		{ID: "on-beryl", Status: Warn, Detail: "not on the Beryl"},
		{ID: "egress-ipv4", Status: Pass, Detail: "traffic exits through home (homepi)"},
		{ID: "egress-ipv6", Status: Pass, Detail: "no IPv6 route"},
		{ID: "dns-resolver", Status: Fail, Detail: "upstream resolver is not an expected one"},
		{ID: "dns-sinkhole", Status: Pass, Detail: "all ad domains blocked"},
		{ID: "acl-blocked", Status: Fail, Detail: "reachable"},
	}
}

func TestQualifyOffBeryl(t *testing.T) {
	results := offBerylResults()
	if !QualifyOffBeryl(hotelNet(), results) {
		t.Fatal("hotel network must count as off the Beryl")
	}
	want := map[string]Status{
		"on-beryl":     Warn, // not a travel check: untouched
		"egress-ipv4":  Warn, // home IP at home proves nothing
		"egress-ipv6":  Pass, // a true statement about this network
		"dns-resolver": Warn, // this network's resolver, not the Beryl's
		"dns-sinkhole": Pass,
		"acl-blocked":  Fail, // tailnet exposure is real wherever we are
	}
	for _, r := range results {
		if r.Status != want[r.ID] {
			t.Errorf("%s: status %s, want %s", r.ID, r.Status, want[r.ID])
		}
		qualified := r.ID == "egress-ipv4" || r.ID == "dns-resolver"
		if got := strings.HasPrefix(r.Detail, offBerylNote); got != qualified {
			t.Errorf("%s: note present %v, want %v (%q)", r.ID, got, qualified, r.Detail)
		}
	}

	// Idempotent: a second pass does not stack the note.
	QualifyOffBeryl(hotelNet(), results)
	if strings.Count(results[3].Detail, offBerylNote) != 1 {
		t.Errorf("note repeated: %q", results[3].Detail)
	}
}

func TestQualifyOffBerylLeavesOtherRunsAlone(t *testing.T) {
	router := berylNet()
	router.OnRouter = true
	router.Gateway.IP = hotelGW // the router's own default route is its WAN
	noGateway := hotelNet()
	noGateway.GatewayErr = errors.New("no default route")

	for name, n := range map[string]Network{"on beryl": berylNet(), "router": router, "no gateway": noGateway} {
		results := offBerylResults()
		if QualifyOffBeryl(n, results) {
			t.Errorf("%s: must not count as off the Beryl", name)
		}
		if results[3].Status != Fail {
			t.Errorf("%s: dns-resolver changed to %s", name, results[3].Status)
		}
	}
}

func TestVerdict(t *testing.T) {
	cases := []struct {
		name    string
		results []Result
		off     bool
		status  Status
		title   string
		ids     string
	}{
		{"all pass", []Result{{ID: "a", Status: Pass}, {ID: "b", Status: Skip}}, false, Pass, "All checks passed", ""},
		{"warnings", []Result{{ID: "a", Status: Pass}, {ID: "b", Status: Warn}}, false, Warn, "Passed with warnings", "b"},
		{"failure wins", []Result{{ID: "a", Status: Fail}, {ID: "b", Status: Warn}}, true, Fail, "Not fully protected", "a"},
		{"off beryl", []Result{{ID: "a", Status: Pass}, {ID: "b", Status: Warn}}, true, Warn, "Not on the travel router", "b"},
		{"off beryl, clean", []Result{{ID: "a", Status: Pass}}, true, Warn, "Not on the travel router", ""},
		// The headline is about protection: a slow link is marked in the speed block only.
		{"slow link", []Result{{ID: "a", Status: Pass}, {ID: SpeedID, Status: Warn}}, false, Pass, "All checks passed", ""},
		{"too slow to stream", []Result{{ID: "a", Status: Pass}, {ID: SpeedID, Status: Fail}}, false, Pass, "All checks passed", ""},
		{"slow link and a real warning", []Result{{ID: SpeedID, Status: Warn}, {ID: "b", Status: Warn}}, false, Warn, "Passed with warnings", "b"},
	}
	for _, c := range cases {
		v := Report{Results: c.results, OffBeryl: c.off}.Verdict()
		if v.Status != c.status || v.Title != c.title || strings.Join(v.IDs, ",") != c.ids {
			t.Errorf("%s: got %+v", c.name, v)
		}
	}
}
