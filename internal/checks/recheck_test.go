package checks

import (
	"strings"
	"testing"
)

func TestRecheckable(t *testing.T) {
	for _, c := range []struct {
		r    Result
		want bool
	}{
		{Result{ID: "svc-hass", Status: Fail}, true},
		{Result{ID: "egress-ipv4", Status: Fail}, true},
		{Result{ID: "egress-ipv4", Status: Warn}, false},
		{Result{ID: "lan-leak", Status: Fail}, false},     // real traffic is the evidence
		{Result{ID: "wan-exposure", Status: Fail}, false}, // config, not the network
	} {
		if got := Recheckable(c.r); got != c.want {
			t.Errorf("%s %s: got %v", c.r.ID, c.r.Status, got)
		}
	}
}

func TestMergeRecheck(t *testing.T) {
	first := Result{ID: "svc-hass", Status: Fail, Value: "timed out", Detail: "no answer within 5s", Impact: Health}

	got := MergeRecheck(first, Result{ID: "svc-hass", Status: Pass, Value: "200", Impact: Health}, RecheckDelay)
	if got.Status != Warn || got.Value != "recovered" || got.Impact != Health ||
		!strings.Contains(got.Detail, "failed once (timed out), then 200 on a recheck 10s later") ||
		!strings.Contains(got.Detail, "first attempt: no answer within 5s") {
		t.Errorf("recovered: %+v", got)
	}

	got = MergeRecheck(first, Result{ID: "svc-hass", Status: Fail, Value: "refused", Detail: "RST", Impact: Health}, RecheckDelay)
	if got.Status != Fail || got.Value != "refused" || !strings.HasPrefix(got.Detail, "confirmed: failed twice, 10s apart; RST") {
		t.Errorf("confirmed: %+v", got)
	}
}
