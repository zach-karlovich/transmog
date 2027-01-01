package checks

// dns-resolver: which recursive resolver ultimately answers our queries?
//
// whoami.akamai.net returns the IP of the resolver that asked Akamai's
// authoritative servers. With the router set up correctly that is Quad9 (via
// AdGuard over DoT), not the hotel's resolver.
//
// A pass proves: that resolver IP is in dns.resolver_cidrs, its reverse
// name ends in one of dns.resolver_ptr_suffixes, or (on the router) it
// belongs to a known operator that AdGuard is configured to use.
//
// A fail needs evidence that the local network answers: a private address,
// or (on the router) the same resolver, or its /24, that answers when the
// uplink's own DNS server is asked the same question. When that range is
// also an allowed one (a hotel resolver that forwards to Cloudflare, say),
// whoami cannot tell the two paths apart, so the result is a warning, never
// a pass. Anything else is an unrecognized resolver: a warning, with the
// range offered in Settings, because operators add egress ranges and
// AdGuard's upstreams change.
//
// Under the none profile (no tunnel) with no AdGuard upstreams configured,
// the local network's resolver is what is expected: it is reported as a
// pass, not judged.
//
// A pass does NOT prove: that the router reaches Quad9 over encrypted DoT.
// If AdGuard falls back to plain DNS to 9.9.9.9, whoami still says Quad9
// while the queries cross the hotel network in cleartext. That is only
// visible on the router (v1 router-scope check).

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
)

const whoamiName = "whoami.akamai.net"

// WhoamiName is the name whose answer is the resolver that asked for it.
const WhoamiName = whoamiName

// ResolverIdentity identifies the upstream recursive resolver.
type ResolverIdentity struct {
	Resolver    Resolver // the system resolver
	AllowNets   []netip.Prefix
	PTRSuffixes []string
	// Upstreams returns AdGuard's configured upstreams (router scope),
	// to recognize their operators. Nil elsewhere.
	Upstreams func() []string
	// Local asks the uplink's own DNS server (the hotel's) who resolves
	// for it, through the local network (router scope). Nil elsewhere.
	Local func(context.Context) (netip.Addr, error)
	// Profile is the run's expected egress.
	Profile config.Profile
}

// resolverFix offers the /24 of an unrecognized resolver for
// dns.resolver_cidrs.
func resolverFix(ip netip.Addr) *Fix {
	bits := 24
	if ip.Is6() {
		bits = 48
	}
	p, _ := ip.Prefix(bits)
	return &Fix{Key: "dns.resolver_cidrs", Value: p.String(), Why: "the range of the resolver answering now"}
}

// knownOperators recognizes the resolvers of well-known DNS operators, by
// the host of an upstream AdGuard uses. Quad9's resolvers have reverse
// names; Cloudflare's do not, so its published ranges are used.
var knownOperators = []struct {
	name     string
	upstream string // host suffix in AdGuard's upstream
	ptr      []string
	nets     []netip.Prefix
}{
	{name: "Quad9", upstream: "quad9.net", ptr: []string{"quad9.net", "pch.net", "woodynet.net"}},
	{name: "Cloudflare", upstream: "cloudflare-dns.com", nets: prefixes(
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")},
}

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// operatorOf names the known operator, among AdGuard's upstreams, that ip
// (with reverse names) belongs to, or "".
func operatorOf(upstreams []string, ip netip.Addr, names []string) string {
	for _, op := range knownOperators {
		used := false
		for _, u := range upstreams {
			if strings.Contains(strings.ToLower(u), op.upstream) {
				used = true
			}
		}
		if !used {
			continue
		}
		for _, p := range op.nets {
			if p.Contains(ip) {
				return op.name
			}
		}
		if ptrMatch(names, op.ptr) != "" {
			return op.name
		}
	}
	return ""
}

// ptrMatch returns the suffix one of the reverse names ends in, or "".
func ptrMatch(names, suffixes []string) string {
	for _, name := range names {
		host := strings.ToLower(strings.TrimSuffix(name, "."))
		for _, suffix := range suffixes {
			suffix = strings.ToLower(strings.TrimPrefix(suffix, "."))
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return suffix
			}
		}
	}
	return ""
}

// sameSlash24 reports whether two IPv4 addresses share a /24.
func sameSlash24(a, b netip.Addr) bool {
	if !a.Is4() || !b.Is4() {
		return a == b
	}
	p, _ := a.Prefix(24)
	return p.Contains(b)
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

	// AdGuard's own upstreams come first: they are read from its config, so
	// an answer from one of their operators is the configured path.
	var upstreams []string
	if c.Upstreams != nil {
		upstreams = c.Upstreams()
		if op := operatorOf(upstreams, ip, names); op != "" {
			return Outcome{Status: Pass, Value: value, Expected: expected,
				Detail: "upstream resolver belongs to " + op + ", one of AdGuard's upstreams; " + limit}
		}
	}
	match := c.match(ip, names)
	if c.Profile == config.ProfileNone && len(upstreams) == 0 {
		if match != "" {
			// No AdGuard upstream exists here, so the limit is about the
			// path, not about AdGuard: the local network's resolver may be
			// the one forwarding to this operator.
			return Outcome{Status: Pass, Value: value, Expected: expected,
				Detail: "upstream resolver matches " + match + "; this names the resolver that answered, not the path to it: " +
					"with no tunnel, lookups may cross the local network as plaintext DNS"}
		}
		return Outcome{Status: Pass, Value: value, Expected: "any (no tunnel)",
			Detail: "no tunnel configured and no encrypted upstream set up, so the local network's resolver answers, as expected; " +
				"it can see every name looked up"}
	}
	if match == "" && !config.IsPublic(ip) {
		return Outcome{Status: Fail, Value: value, Expected: expected,
			Detail: "the resolver has a reserved or non-public address: DNS is answered on the local network, not by your upstream"}
	}
	// The uplink's own DNS server is asked before an allowed range can
	// pass: a hotel resolver that forwards to an allowed operator answers
	// from that operator's range too.
	var local string
	if c.Local != nil {
		switch hotel, err := c.Local(ctx); {
		case err != nil:
			local = "the local network's own resolver could not be asked (" + err.Error() + ")"
		case sameSlash24(hotel, ip) && match != "":
			return Outcome{Status: Warn, Value: value, Expected: expected,
				Detail: fmt.Sprintf("the resolver matches %s, but the local network's own resolver (%s, the one its DHCP hands out) resolves from the same range, "+
					"so it cannot be told whether lookups reach your upstream directly or pass through the local network's resolver in cleartext; "+
					"an encrypted upstream in AdGuard Home settles it", match, hotel)}
		case sameSlash24(hotel, ip):
			return Outcome{Status: Fail, Value: value, Expected: expected,
				Detail: fmt.Sprintf("the local network's resolver answers (%s, the one its DHCP hands out, resolves from the same range): "+
					"DNS is not going to your upstream", hotel)}
		default:
			local = fmt.Sprintf("not the local network's resolver (that one resolves from %s)", hotel)
		}
	}
	if match != "" {
		return Outcome{Status: Pass, Value: value, Expected: expected,
			Detail: joinDetail("upstream resolver matches "+match, local, limit)}
	}
	return Outcome{Status: Warn, Value: value, Expected: expected, Fix: resolverFix(ip),
		Detail: joinDetail("unrecognized resolver: not in dns.resolver_cidrs and not a known operator AdGuard uses", local,
			"if it is your upstream, add its range in Settings")}
}

// match returns what the resolver matched ("198.51.100.0/24", "*.quad9.net")
// or "" if nothing did.
func (c ResolverIdentity) match(ip netip.Addr, names []string) string {
	for _, p := range c.AllowNets {
		if p.Contains(ip) {
			return p.String()
		}
	}
	if s := ptrMatch(names, c.PTRSuffixes); s != "" {
		return "*." + s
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
