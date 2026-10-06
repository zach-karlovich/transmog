package checks

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestTailscaleKey(t *testing.T) {
	now := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		expiry time.Time
		err    error
		want   Status
	}{
		{"tagged: no expiry", time.Time{}, nil, Pass},
		{"months left", now.Add(90 * 24 * time.Hour), nil, Pass},
		{"a week left", now.Add(7 * 24 * time.Hour), nil, Warn},
		{"expired", now.Add(-time.Hour), nil, Fail},
		{"tailscaled down", time.Time{}, errors.New("no socket"), Warn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := TailscaleKey{Now: func() time.Time { return now },
				State: func(context.Context) platform.TailscaleState {
					return platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Running", KeyExpiry: tt.expiry}, Err: tt.err}
				}}
			if got := c.Run(context.Background()); got.Status != tt.want {
				t.Fatalf("got %s %q %q", got.Status, got.Value, got.Detail)
			}
		})
	}
}

// Logged out must not pass (no key in use has no expiry to read), and no
// Tailscale at all is a skip.
func TestTailscaleKeyNotConnected(t *testing.T) {
	run := func(s platform.TailscaleState) Outcome {
		return TailscaleKey{State: func(context.Context) platform.TailscaleState { return s }}.Run(context.Background())
	}
	if o := run(platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "NeedsLogin"}}); o.Status != Warn {
		t.Errorf("logged out: %+v", o)
	}
	if o := run(platform.TailscaleState{Absent: true, Err: errors.New("no socket")}); o.Status != Skip {
		t.Errorf("absent: %+v", o)
	}
}
