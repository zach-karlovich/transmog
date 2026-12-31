package checks

// private-relay: does this network opt out of iCloud Private Relay?
//
// With Private Relay on, Apple devices resolve DNS through Apple's relay
// (Cloudflare/Akamai) instead of the network's resolver, so the router's
// AdGuard blocking and Quad9 upstream never see those lookups, and
// /etc/resolv.conf still looks correct. Apple's documented network opt-out
// is to make mask.icloud.com and mask-h2.icloud.com fail to resolve; devices
// then turn Private Relay off for this network only and use its DNS.
//
// A pass proves: both relay hostnames are blocked by the network's resolver,
// which did resolve the control name (the positive control: without it, a
// resolver that answers nothing would look like one that blocks). It does
// not prove Private Relay is off on every device (a device that cached
// relay configuration may take a moment to notice).

import (
	"context"
	"fmt"
	"strings"
)

// relayHosts are the hostnames Apple documents for the network opt-out.
var relayHosts = []string{"mask.icloud.com", "mask-h2.icloud.com"}

// PrivateRelay checks that the network blocks iCloud Private Relay.
type PrivateRelay struct {
	Resolver NamedResolver // the router queried directly, or the system resolver on the router
	Control  string        // dns.control_domain: a name that must resolve
}

func (PrivateRelay) Info() Info {
	return Info{ID: "private-relay", Category: "dns", Scope: ScopeBoth, Needs: NeedsInternet, Impact: Health}
}

func (c PrivateRelay) Run(ctx context.Context) Outcome {
	const expected = "mask.icloud.com, mask-h2.icloud.com blocked"
	if addrs, err := lookup(ctx, c.Resolver.Resolver, c.Control); err != nil || !hasPublicAddr(addrs) {
		return Outcome{Status: Warn, Value: "inconclusive", Expected: expected, Detail: fmt.Sprintf(
			"control domain %s did not resolve via %s, so a blocked name cannot be told from a resolver that answers nothing",
			c.Control, c.Resolver.Name)}
	}
	var allowed, unclear []string
	for _, host := range relayHosts {
		switch classifyAnswer(lookup(ctx, c.Resolver.Resolver, host)) {
		case answerReal:
			allowed = append(allowed, host)
		case answerError:
			unclear = append(unclear, host)
		}
	}
	switch {
	case len(allowed) > 0:
		return Outcome{Status: Warn, Value: "allowed", Expected: expected, Detail: joinDetail(
			"iCloud Private Relay is allowed on this network: Apple devices with it on send DNS to Apple's relay, "+
				"bypassing the router's DNS blocking and resolver",
			"fix: block "+strings.Join(relayHosts, " and ")+" in AdGuard (rule: ||mask.icloud.com^$dnsrewrite=NXDOMAIN)",
			"resolver: "+c.Resolver.Name)}
	case len(unclear) > 0:
		return Outcome{Status: Warn, Value: "inconclusive", Expected: expected,
			Detail: "lookup errors for " + strings.Join(unclear, ", ") + " via " + c.Resolver.Name}
	}
	return Outcome{Status: Pass, Value: "blocked", Expected: expected,
		Detail: "network opts out of iCloud Private Relay, so Apple devices use its DNS; resolver: " + c.Resolver.Name}
}
