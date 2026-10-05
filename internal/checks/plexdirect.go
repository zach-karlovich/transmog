package checks

// plex-direct: can Plex clients use a direct, encrypted connection?
//
// Plex's TLS certificates are for names like
// 100-101-102-103.<hash>.plex.direct, which resolve to the embedded IP. DNS
// rebind protection (AdGuard, many routers) blocks answers that point at
// private or CGNAT space. Plex then falls back to its relay: slower, capped
// and routed through Plex's servers. This looks like "bad speed".
//
// A pass proves: the system resolver returns the NAS tailnet IP for its
// plex.direct name.

import (
	"context"
	"net/netip"
	"strings"
)

// plexDirectHash stands in for the per-server certificate hash. plex.direct
// answers any 32-hex label with the IP encoded in the first label, so a fixed
// dummy value tests the same rebind path without revealing the real one.
const plexDirectHash = "0123456789abcdef0123456789abcdef"

// PlexDirect checks that plex.direct names for the NAS are not rebind-blocked.
type PlexDirect struct {
	// Resolvers are queried in order: the system resolver, plus the router
	// directly when we are on its LAN, so a block can be attributed.
	Resolvers []NamedResolver
	NAS       netip.Addr // zero when nas.host is not configured
}

func (PlexDirect) Info() Info {
	return Info{ID: "plex-direct", Category: "dns", Scope: ScopeBoth, Needs: NeedsInternet, Impact: Health}
}

func (c PlexDirect) Run(ctx context.Context) Outcome {
	if !c.NAS.IsValid() {
		return skipped("nas.host not configured")
	}
	if !c.NAS.Is4() {
		return skipped("plex.direct check supports IPv4 NAS addresses only")
	}
	name := strings.ReplaceAll(c.NAS.String(), ".", "-") + "." + plexDirectHash + ".plex.direct"
	expected := c.NAS.String()

	var statuses []Status
	var details []string
	for _, nr := range c.Resolvers {
		addrs, err := lookup(ctx, nr.Resolver, name)
		status, summary := judgePlexDirect(addrs, err, expected)
		statuses = append(statuses, status)
		details = append(details, nr.Name+": "+summary)
	}
	status := Worst(statuses...)
	value := map[Status]string{Pass: expected, Warn: "lookup error", Fail: "blocked or rewritten"}[status]
	detail := strings.Join(details, "; ")
	if status == Fail {
		detail += ". Whitelist the plex.direct domain in that resolver's DNS rebind protection " +
			"(allow the domain, not a private IP range, so rebind protection stays on for everything else)"
	}
	return Outcome{Status: status, Value: value, Expected: expected, Detail: detail}
}

// judgePlexDirect classifies one resolver's answer for the plex.direct name.
func judgePlexDirect(addrs []string, err error, expected string) (Status, string) {
	switch classifyAnswer(addrs, err) {
	case answerBlocked:
		return Fail, "blocked by DNS rebind protection: Plex will fall back to its relay (slow, capped)"
	case answerError:
		return Warn, "lookup failed: " + errString(err)
	}
	for _, a := range addrs {
		if a == expected {
			return Pass, "resolves to the NAS"
		}
	}
	return Fail, "answered " + strings.Join(addrs, ", ") + ": DNS answers are being rewritten"
}

func errString(err error) string {
	if err == nil {
		return "no answer"
	}
	return err.Error()
}
