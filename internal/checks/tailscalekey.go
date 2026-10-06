package checks

// tailscale-key: will the router drop off the tailnet when its key expires?
//
// A Tailscale node key expires (180 days by default) unless the node is
// tagged or expiry is disabled for it in the admin console. When it does,
// tailscaled disconnects: no tunnel, and with the kill switch off, LAN
// traffic leaves through the hotel. Nothing on the router can renew it; it
// needs a re-login or the admin console. This warns ahead of time.
//
// A pass proves: tailscaled answered and is connected (positive control),
// and the key does not expire, or expires more than keyWarn from now.
// Without tailscaled on the system the check skips.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// keyWarn is how long before expiry the check starts warning.
const keyWarn = 14 * 24 * time.Hour

// TailscaleKey reads this node's key expiry.
type TailscaleKey struct {
	// State returns the run's tailscaled snapshot.
	State func(context.Context) platform.TailscaleState
	Now   func() time.Time // time.Now when nil
}

func (TailscaleKey) Info() Info {
	return Info{ID: "tailscale-key", Category: "tailnet", Scope: ScopeRouter}
}

func (c TailscaleKey) Run(ctx context.Context) Outcome {
	const expected = "no expiry, or more than 14 days left"
	ts := c.State(ctx)
	st := ts.Status
	switch {
	case ts.Absent:
		return skipped("Tailscale is not installed")
	case ts.Err != nil:
		return Outcome{Status: Warn, Value: "tailscaled unreadable", Expected: expected, Detail: ts.Err.Error()}
	case !st.Running():
		// Logged out or stopped: a key that is not in use proves nothing,
		// and an expired key looks just like this.
		return Outcome{Status: Warn, Value: "tailscale " + strings.ToLower(orDash(st.BackendState)), Expected: expected,
			Detail: "tailscaled is not connected, so the key cannot be checked; if it says NeedsLogin, the key may have expired: log in again"}
	}
	if st.KeyExpiry.IsZero() {
		return Outcome{Status: Pass, Value: "does not expire", Expected: expected,
			Detail: "the router's node key has no expiry (a tagged node, or expiry disabled in the admin console)"}
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	left := st.KeyExpiry.Sub(now())
	when := st.KeyExpiry.Local().Format("2 Jan 2006")
	const fix = "renew it in the Tailscale admin console (Machines > the router > Disable key expiry, or re-authenticate)"
	switch {
	case left <= 0:
		return Outcome{Status: Fail, Value: "expired " + when, Expected: expected,
			Detail: "the router's node key has expired: it is off the tailnet, so there is no tunnel; " + fix}
	case left < keyWarn:
		return Outcome{Status: Warn, Value: fmt.Sprintf("expires in %d days", int(left.Hours()/24)), Expected: expected,
			Detail: "the router's node key expires on " + when + "; then the tunnel stops until it is renewed; " + fix}
	}
	return Outcome{Status: Pass, Value: "expires " + when, Expected: expected,
		Detail: fmt.Sprintf("the router's node key expires in %d days", int(left.Hours()/24))}
}
