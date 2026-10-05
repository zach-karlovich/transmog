package checks

import (
	"errors"
	"strings"
	"testing"
)

func offRouterResults() []Result {
	return []Result{
		{ID: "on-router", Status: Warn, Detail: "not on the router"},
		{ID: "egress-ipv4", Status: Pass, Detail: "traffic exits through home (the exit node)"},
		{ID: "egress-ipv6", Status: Pass, Detail: "no IPv6 route"},
		{ID: "dns-resolver", Status: Fail, Detail: "upstream resolver is not an expected one"},
		{ID: "dns-sinkhole", Status: Pass, Detail: "all ad domains blocked"},
		{ID: "acl-blocked", Status: Fail, Detail: "reachable"},
	}
}

func TestQualifyOffRouter(t *testing.T) {
	results := offRouterResults()
	if !QualifyOffRouter(hotelNet(), results) {
		t.Fatal("hotel network must count as off the router")
	}
	want := map[string]Status{
		"on-router":     Warn, // not a travel check: untouched
		"egress-ipv4":  Warn, // home IP at home proves nothing
		"egress-ipv6":  Pass, // a true statement about this network
		"dns-resolver": Warn, // this network's resolver, not the router's
		"dns-sinkhole": Pass,
		"acl-blocked":  Fail, // tailnet exposure is real wherever we are
	}
	for _, r := range results {
		if r.Status != want[r.ID] {
			t.Errorf("%s: status %s, want %s", r.ID, r.Status, want[r.ID])
		}
		qualified := r.ID == "egress-ipv4" || r.ID == "dns-resolver"
		if got := strings.HasPrefix(r.Detail, offRouterNote); got != qualified {
			t.Errorf("%s: note present %v, want %v (%q)", r.ID, got, qualified, r.Detail)
		}
	}

	// Idempotent: a second pass does not stack the note.
	QualifyOffRouter(hotelNet(), results)
	if strings.Count(results[3].Detail, offRouterNote) != 1 {
		t.Errorf("note repeated: %q", results[3].Detail)
	}
}

func TestQualifyOffRouterLeavesOtherRunsAlone(t *testing.T) {
	router := lanNet()
	router.OnRouter = true
	router.Gateway.IP = hotelGW // the router's own default route is its WAN
	noGateway := hotelNet()
	noGateway.GatewayErr = errors.New("no default route")

	for name, n := range map[string]Network{"on beryl": lanNet(), "router": router, "no gateway": noGateway} {
		results := offRouterResults()
		if QualifyOffRouter(n, results) {
			t.Errorf("%s: must not count as off the router", name)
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
		{"all pass", []Result{{ID: "a", Status: Pass}, {ID: "b", Status: Skip}}, false, Pass, "Protected", ""},
		{"warnings", []Result{{ID: "a", Status: Pass}, {ID: "b", Status: Warn}}, false, Warn, "Protected, with warnings", "b"},
		{"failure wins", []Result{{ID: "a", Status: Fail}, {ID: "b", Status: Warn}}, true, Fail, "Not fully protected", "a"},
		{"off beryl", []Result{{ID: "a", Status: Pass}, {ID: "b", Status: Warn}}, true, Warn, "Not on the travel router", "b"},
		{"off beryl, clean", []Result{{ID: "a", Status: Pass}}, true, Warn, "Not on the travel router", ""},
		// The headline is about protection: a slow link is marked in the speed block only.
		{"slow link", []Result{{ID: "a", Status: Pass}, {ID: SpeedID, Status: Warn}}, false, Pass, "Protected", ""},
		{"too slow to stream", []Result{{ID: "a", Status: Pass}, {ID: SpeedID, Status: Fail}}, false, Pass, "Protected", ""},
		{"slow link and a real warning", []Result{{ID: SpeedID, Status: Warn}, {ID: "b", Status: Warn}}, false, Warn, "Protected, with warnings", "b"},
	}
	for _, c := range cases {
		v := Report{Results: c.results, OffRouter: c.off}.Verdict()
		if v.Status != c.status || v.Title != c.title || strings.Join(v.IDs, ",") != c.ids {
			t.Errorf("%s: got %+v", c.name, v)
		}
	}
}

// Health problems (a service down, the NAS asleep) are listed apart and
// never change the headline; a protection problem still does.
func TestVerdictHealth(t *testing.T) {
	down := Result{ID: "svc-hass", Status: Fail, Impact: Health}
	slow := Result{ID: "dns-reliability", Status: Warn, Impact: Health}
	v := Report{Results: []Result{{ID: "egress-ipv4", Status: Pass}, down, slow}}.Verdict()
	if v.Status != Pass || v.Title != "Protected" || strings.Join(v.Health, ",") != "svc-hass,dns-reliability" {
		t.Fatalf("health only: %+v", v)
	}
	v = Report{Results: []Result{{ID: "lan-leak", Status: Pass}, {ID: "wan-exposure", Status: Fail, Impact: Protection}, down}}.Verdict()
	if v.Status != Fail || strings.Join(v.IDs, ",") != "wan-exposure" || strings.Join(v.Health, ",") != "svc-hass" {
		t.Fatalf("protection and health: %+v", v)
	}
}

// Direct mode never reads as protected, however clean the run.
func TestVerdictDirect(t *testing.T) {
	directEgress := Result{ID: "egress-ipv4", Status: Warn, Detail: "direct egress: traffic is not tunneled"}
	homeIP := Result{ID: "egress-ipv4", Status: Warn, Detail: "egress is the home IP but direct was expected"}
	cases := []struct {
		name    string
		expect  string
		results []Result
		off     bool
		status  Status
		title   string
		ids     string
	}{
		{"clean", "direct", []Result{directEgress, {ID: "a", Status: Pass}}, false, Warn, "Not protected: direct mode", ""},
		{"a real warning", "direct", []Result{directEgress, {ID: "b", Status: Warn}}, false, Warn, "Not protected: direct mode", "b"},
		{"still going home", "direct", []Result{homeIP}, false, Warn, "Not protected: direct mode", "egress-ipv4"},
		{"failure", "direct", []Result{directEgress, {ID: "c", Status: Fail}}, false, Fail, "Not protected: direct mode", "c"},
		{"portal first", "direct", []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}, false, Warn, "Not protected yet: captive portal", "captive-portal"},
		{"off beryl", "direct", []Result{directEgress}, true, Warn, "Not on the travel router", ""},
		{"home egress warning is not by design", "home", []Result{directEgress}, false, Warn, "Protected, with warnings", "egress-ipv4"},
		{"unset", "unset", []Result{{ID: "egress-ipv4", Status: Warn}}, false, Warn, "Not verified: no expected profile", "egress-ipv4"},
	}
	for _, c := range cases {
		v := Report{ExpectedEgress: c.expect, Results: c.results, OffRouter: c.off}.Verdict()
		if v.Status != c.status || v.Title != c.title || strings.Join(v.IDs, ",") != c.ids {
			t.Errorf("%s: got %+v", c.name, v)
		}
	}
}
