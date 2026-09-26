package checks

import (
	"strings"
	"testing"
	"time"
)

func TestExplainPathChange(t *testing.T) {
	flip := time.Date(2026, 9, 26, 12, 39, 44, 0, time.UTC)
	recovered := Result{ID: "dns-reliability", Status: Warn, Value: "recovered", Detail: "failed once"}
	for _, c := range []struct {
		name  string
		r     Result
		after time.Duration
		want  bool
	}{
		{"recovered 12 s after the flip", recovered, 12 * time.Second, true},
		{"failed 30 s after", Result{ID: "dns-reliability", Status: Fail}, 30 * time.Second, true},
		{"long after", recovered, 5 * time.Minute, false},
		{"passed", Result{ID: "dns-reliability", Status: Pass}, 12 * time.Second, false},
		{"another check", Result{ID: "svc-hass", Status: Warn}, 12 * time.Second, false},
	} {
		r := c.r
		ExplainPathChange(&r, "the switch to home", flip, flip.Add(c.after))
		if got := strings.HasPrefix(r.Detail, "right after the switch to home"); got != c.want {
			t.Errorf("%s: %q", c.name, r.Detail)
		}
	}
	r := recovered
	ExplainPathChange(&r, "the switch", time.Time{}, flip)
	if r.Detail != "failed once" {
		t.Errorf("no path change known: %q", r.Detail)
	}
}
