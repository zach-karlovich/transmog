package checks

// nas-ping: does the NAS answer over the tailnet?
//
// This is informational. The ACL may legitimately filter ICMP, so a missing
// reply is warn, never fail; plex-identity is the check that matters for
// reachability. The method (icmp-unprivileged, icmp-privileged, tcp-connect)
// is always reported so the result is honest about what was tested.

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// NASPing pings the NAS.
type NASPing struct {
	Net      Network
	Proof    *NASProof  // required before pinging a subnet-routed NAS
	NAS      netip.Addr // zero when nas.host is not configured
	PlexPort int        // TCP fallback target
	// Ping is platform.Ping in production.
	Ping func(context.Context, netip.Addr, int) (platform.PingResult, error)
}

func (NASPing) Info() Info {
	return Info{ID: "nas-ping", Category: "tailnet", Scope: ScopeBoth, Needs: NeedsInternet, Impact: Health}
}

func (c NASPing) Run(ctx context.Context) Outcome {
	if !c.NAS.IsValid() {
		return skipped("nas.host not configured")
	}
	gate := admit(ctx, c.Net, c.Proof, c.NAS)
	if !gate.allowed {
		return skipped(gate.reason)
	}

	res, err := c.Ping(ctx, c.NAS, c.PlexPort)
	if err != nil {
		return Outcome{Status: Warn, Value: "no reply (" + string(res.Method) + ")", Expected: "reply",
			Detail: joinDetail("no reply: "+err.Error()+"; the ACL may filter ICMP, see plex-identity", gate.taint)}
	}
	return Outcome{Status: Pass, Value: fmt.Sprintf("%v (%s)", res.RTT.Round(time.Millisecond), res.Method),
		Expected: "reply", Detail: joinDetail("NAS answered", gate.taint)}
}
