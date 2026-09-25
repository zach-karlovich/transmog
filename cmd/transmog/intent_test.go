package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
)

func TestIntentOf(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	home := platform.ExitNodeIntent{Enabled: true, ExitNode: netip.MustParseAddr("100.64.0.20")}
	off := platform.ExitNodeIntent{Enabled: true}
	cases := []struct {
		name    string
		r       intentReading
		movedAt time.Time
		want    serve.Intent
		ok      bool
	}{
		{"home, switch agrees", intentReading{exit: home, sw: "home"}, time.Time{}, serve.Intent{Profile: "home", Switch: "home"}, true},
		{"direct, no switch", intentReading{exit: off}, time.Time{}, serve.Intent{Profile: "direct"}, true},
		{"tailscale disabled", intentReading{exit: platform.ExitNodeIntent{ExitNode: home.ExitNode}}, time.Time{}, serve.Intent{Profile: "direct"}, true},
		// Flipped toward the dot a moment ago; GL has not cleared the exit node yet.
		{"switch just moved to direct", intentReading{exit: home, sw: "direct"}, now.Add(-3 * time.Second),
			serve.Intent{Profile: "home", Switch: "direct", Moving: "direct"}, true},
		{"switch just moved home", intentReading{exit: off, sw: "home"}, now.Add(-3 * time.Second),
			serve.Intent{Profile: "direct", Switch: "home", Moving: "home"}, true},
		// Set in the GL UI with the switch toward the dot: the setting wins.
		{"old disagreement", intentReading{exit: home, sw: "direct"}, now.Add(-time.Minute),
			serve.Intent{Profile: "home", Switch: "direct"}, true},
		{"disagreement since start", intentReading{exit: home, sw: "direct"}, time.Time{},
			serve.Intent{Profile: "home", Switch: "direct"}, true},
		{"setting unreadable", intentReading{exitErr: errors.New("no file"), sw: "home"}, time.Time{}, serve.Intent{}, false},
	}
	for _, c := range cases {
		got, ok := intentOf(c.r, c.movedAt, now)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}
