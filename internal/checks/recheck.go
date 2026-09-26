package checks

import (
	"fmt"
	"strings"
	"time"
)

// A network probe can fail once for reasons that say nothing about the
// setup: a Tailscale peer path still being set up after a restart, one
// dropped packet, a server's slow second. A failure is only claimed when a
// fresh recheck, a few seconds later, fails too. A failure that does not
// repeat is kept as a warning ("recovered"), so flapping stays visible in
// the history instead of disappearing.
//
// Checks that read local state (firewall, routing rules, config files) or
// watch real traffic (lan-leak) are not rechecked: what they saw is the
// evidence itself.

// RecheckDelay is how long the recheck waits after the first attempt.
const RecheckDelay = 10 * time.Second

// recheckable lists the network probes whose failures are rechecked.
var recheckable = map[string]bool{
	"egress-ipv4": true, "egress-udp": true, "egress-ipv6": true,
	"dns-resolver": true, "dns-sinkhole": true, "private-relay": true, "plex-direct": true, "dns-reliability": true,
	"plex-identity": true, "nas-ping": true, "acl-blocked": true, "clock": true,
}

// Recheckable reports whether a result should be rechecked before its
// failure is claimed.
func Recheckable(r Result) bool {
	return r.Status == Fail && (recheckable[r.ID] || strings.HasPrefix(r.ID, "svc-"))
}

// MergeRecheck combines a failed first attempt with its recheck.
func MergeRecheck(first, again Result, delay time.Duration) Result {
	after := delay.Round(time.Second)
	if again.Status == Fail {
		again.Detail = joinDetail(fmt.Sprintf("confirmed: failed twice, %s apart", after), again.Detail)
		again.DurationMS += first.DurationMS
		return again
	}
	out := first
	out.Status = Warn
	out.Value = "recovered"
	out.Detail = joinDetail(
		fmt.Sprintf("failed once (%s), then %s on a recheck %s later: a passing problem, not a lasting one", orDash(first.Value), orDash(again.Value), after),
		"first attempt: "+first.Detail)
	out.DurationMS += again.DurationMS
	return out
}
