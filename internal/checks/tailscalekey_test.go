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
				Status: func(context.Context) (platform.TailscaleStatus, error) {
					return platform.TailscaleStatus{BackendState: "Running", KeyExpiry: tt.expiry}, tt.err
				}}
			if got := c.Run(context.Background()); got.Status != tt.want {
				t.Fatalf("got %s %q %q", got.Status, got.Value, got.Detail)
			}
		})
	}
}
