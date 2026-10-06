package main

import (
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/serve"
)

// Seen on a live router: connections opened while GL applied the exit node
// after a switch to home were judged as leaks. The watcher now waits out
// the switch.
func TestJudgeLeaks(t *testing.T) {
	flip := time.Date(2026, 9, 26, 12, 29, 53, 0, time.UTC)
	home := &serve.Intent{Profile: "home", Since: flip}
	for _, c := range []struct {
		name string
		in   *serve.Intent
		at   time.Duration
		want bool
	}{
		{"unknown intent", nil, time.Minute, false},
		{"direct", &serve.Intent{Profile: "direct", Since: flip}, time.Minute, false},
		{"switch still moving", &serve.Intent{Profile: "direct", Moving: "home", Since: flip}, time.Minute, false},
		{"home, 10 s after the flip", home, 10 * time.Second, false},
		{"home, settled", home, switchSettle, true},
	} {
		if got := judgeLeaks(c.in, flip.Add(c.at)); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}
