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
		"on-router":    Warn, // not a travel check: untouched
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
