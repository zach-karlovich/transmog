package checks

// dns-sinkhole: are ad domains blocked by the router's AdGuard?
//
// Each resolver is first given a positive control: a domain that must
// resolve to a real public address. Without it, a captive portal or broken
// DNS that answers NXDOMAIN for everything would look like perfect ad
// blocking.
//
// A pass proves: the control resolves and every ad domain is blocked
// (NXDOMAIN or 0.0.0.0/::) through the system resolver and, when we are on
// the router's LAN, through the router queried directly.

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
)

// NamedResolver pairs a resolver with a label for the report.
type NamedResolver struct {
	Name     string // e.g. "system" or "router 192.168.8.1"
	Resolver Resolver
}

// Sinkhole tests ad blocking on one or more resolvers.
type Sinkhole struct {
	Resolvers     []NamedResolver
	AdDomains     []string
	ControlDomain string
	// Skipped explains a resolver that was deliberately not queried, e.g.
	// the router when we are not on its LAN.
	Skipped string
}

func (Sinkhole) Info() Info {
	return Info{ID: "dns-sinkhole", Category: "dns", Scope: ScopeBoth, Needs: NeedsInternet, Impact: Health}
}

// resolverVerdict is the outcome for one resolver.
type resolverVerdict struct {
	status  Status
	summary string
	blocks  bool // every ad domain was blocked (only meaningful when status is Pass)
}

func (c Sinkhole) Run(ctx context.Context) Outcome {
	if len(c.AdDomains) == 0 {
		return skipped("no ad domains configured")
	}

	var statuses []Status
	var details []string
	verdicts := map[string]resolverVerdict{}
	for _, nr := range c.Resolvers {
		v := c.judgeResolver(ctx, nr.Resolver)
		verdicts[nr.Name] = v
		statuses = append(statuses, v.status)
		details = append(details, nr.Name+": "+v.summary)
	}

	// The router blocks ads but the system resolver does not: this machine is
	// not using the router's DNS.
	if sys, ok := verdicts["system"]; ok && sys.status == Fail {
		for name, v := range verdicts {
			if name != "system" && v.blocks {
				details = append(details, name+" blocks ads but the system resolver does not: this machine is not using the router's DNS "+
					"(commonly iCloud Private Relay or browser DNS-over-HTTPS; see private-relay)")
				break
			}
		}
	}
	if c.Skipped != "" {
		details = append(details, c.Skipped)
	}

	status := Worst(statuses...)
	value := map[Status]string{Pass: "blocked", Warn: "inconclusive", Fail: "NOT blocked"}[status]
	return Outcome{Status: status, Value: value, Expected: "blocked: " + strings.Join(c.AdDomains, ", "),
		Detail: strings.Join(details, "; ")}
}

// judgeResolver runs the control and the ad domains against one resolver.
func (c Sinkhole) judgeResolver(ctx context.Context, r Resolver) resolverVerdict {
	addrs, err := lookup(ctx, r, c.ControlDomain)
	if !hasPublicAddr(addrs) || err != nil {
		return resolverVerdict{status: Warn, summary: fmt.Sprintf(
			"inconclusive: control domain %s did not resolve to a public address (captive portal or broken DNS?)", c.ControlDomain)}
	}

	var leaked, unclear []string
	for _, domain := range c.AdDomains {
		switch classifyAnswer(lookup(ctx, r, domain)) {
		case answerReal:
			leaked = append(leaked, domain)
		case answerError:
			unclear = append(unclear, domain)
		}
	}
	switch {
	case len(leaked) > 0:
		return resolverVerdict{status: Fail, summary: "resolves ad domains: " + strings.Join(leaked, ", ")}
	case len(unclear) > 0:
		return resolverVerdict{status: Warn, summary: "lookup errors (not NXDOMAIN) for: " + strings.Join(unclear, ", ")}
	}
	return resolverVerdict{status: Pass, summary: "control ok, all ad domains blocked", blocks: true}
}

func hasPublicAddr(addrs []string) bool {
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil && config.IsPublic(a.Unmap()) {
			return true
		}
	}
	return false
}
