package checks

// dns-resolver: which recursive resolver ultimately answers our queries?
//
// whoami.akamai.net returns the IP of the resolver that asked Akamai's
// authoritative servers. With the Beryl set up correctly that is Quad9 (via
// AdGuard over DoT), not the hotel's resolver.
//
// A pass proves: that resolver IP is in dns.resolver_cidrs or its reverse
// name ends in one of dns.resolver_ptr_suffixes.
//
// A pass does NOT prove: that the Beryl reaches Quad9 over encrypted DoT.
// If AdGuard falls back to plain DNS to 9.9.9.9, whoami still says Quad9
// while the queries cross the hotel network in cleartext. That is only
// visible on the router (v1 router-scope check).

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

const whoamiName = "whoami.akamai.net"

// ResolverIdentity identifies the upstream recursive resolver.
type ResolverIdentity struct {
	Resolver    Resolver // the system resolver
	AllowNets   []netip.Prefix
	PTRSuffixes []string
}

func (ResolverIdentity) Info() Info {
	return Info{ID: "dns-resolver", Category: "dns", Scope: ScopeBoth, Needs: NeedsInternet}
}

func (c ResolverIdentity) Run(ctx context.Context) Outcome {
	expected := c.expected()
	addrs, err := lookup(ctx, c.Resolver, whoamiName)
	if err != nil || len(addrs) == 0 {
		return Outcome{Status: Warn, Expected: expected,
			Detail: fmt.Sprintf("could not resolve %s: %v", whoamiName, err)}
	}
	ip, err := netip.ParseAddr(addrs[0])
	if err != nil {
		return Outcome{Status: Warn, Value: addrs[0], Expected: expected, Detail: "answer is not an IP address"}
	}

	ptrCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
	names, _ := c.Resolver.LookupAddr(ptrCtx, ip.String()) // a missing PTR is evidence, not an error
	cancel()

	value := ip.String()
	if len(names) > 0 {
		value += " (" + strings.TrimSuffix(names[0], ".") + ")"
	}
	const limit = "cannot see whether AdGuard fell back to plaintext DNS upstream"

	if match := c.match(ip, names); match != "" {
		return Outcome{Status: Pass, Value: value, Expected: expected,
			Detail: "upstream resolver matches " + match + "; " + limit}
	}
	return Outcome{Status: Fail, Value: value, Expected: expected,
		Detail: "upstream resolver is not an expected one: DNS may be answered by the local network's resolver. " +
			"If this resolver is legitimate, add its range to dns.resolver_cidrs"}
}

// match returns what the resolver matched ("198.51.100.0/24", "*.quad9.net")
// or "" if nothing did.
func (c ResolverIdentity) match(ip netip.Addr, names []string) string {
	for _, p := range c.AllowNets {
		if p.Contains(ip) {
			return p.String()
		}
	}
	for _, name := range names {
		host := strings.ToLower(strings.TrimSuffix(name, "."))
		for _, suffix := range c.PTRSuffixes {
			suffix = strings.ToLower(strings.TrimPrefix(suffix, "."))
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return "*." + suffix
			}
		}
	}
	return ""
}

func (c ResolverIdentity) expected() string {
	var parts []string
	for _, p := range c.AllowNets {
		parts = append(parts, p.String())
	}
	for _, s := range c.PTRSuffixes {
		parts = append(parts, "*."+strings.TrimPrefix(s, "."))
	}
	return strings.Join(parts, " | ")
}
