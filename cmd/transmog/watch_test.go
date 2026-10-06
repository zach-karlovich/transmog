package main

import (
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/serve"
)

// Seen on a live router: connections opened while GL applied the exit node
// after a switch to home were judged as leaks. The watcher now waits out
// the switch.
func TestLeakPause(t *testing.T) {
	flip := time.Date(2026, 9, 26, 12, 29, 53, 0, time.UTC)
	home := &serve.Intent{Profile: "home", Since: flip}
	for _, c := range []struct {
		name string
		in   *serve.Intent
		at   time.Duration
		want string
	}{
		{"unknown intent", nil, time.Minute, checks.PauseUnknown},
		{"no tunnel", &serve.Intent{Profile: "none", Since: flip}, time.Minute, checks.PauseNoTunnel},
		{"direct", &serve.Intent{Profile: "direct", Since: flip}, time.Minute, checks.PauseDirect},
		{"switch still moving", &serve.Intent{Profile: "direct", Moving: "home", Since: flip}, time.Minute, checks.PauseDirect},
		{"home, 10 s after the flip", home, 10 * time.Second, checks.PauseSettling},
		{"home, settled", home, agent.SwitchSettle, ""},
	} {
		if got := leakPause(c.in, flip.Add(c.at)); got != c.want {
			t.Errorf("%s: got %q", c.name, got)
		}
	}
}
