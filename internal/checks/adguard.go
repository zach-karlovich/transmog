package checks

// dns-adguard: are AdGuard Home's settings on the router ones that fail
// silently under normal use?
//
// Two settings caused real outages that look like "the Wi-Fi is flaky":
//   - ratelimit: AdGuard counts queries per /24 (ratelimit_subnet_len_ipv4),
//     so every LAN client shares one bucket, and on GL firmware the router's
//     own lookups share another on 127.0.0.1. The default of 20 q/s drops
//     the excess without replying.
//   - a single upstream with no fallback_dns: any upstream error becomes a
//     SERVFAIL for the client, with nothing to retry against.
//
// A pass proves: the config file was read, its dns section was found (the
// positive control is its port setting), the ratelimit is off or at least
// minRateLimit, and there is more than one upstream or a fallback.
//
// dns-reliability measures the behavior itself; this check explains it.
//
// One setting is about protection, not health: an upstream or fallback in
// plain DNS (not tls://, https://, quic://, h3:// or an sdns:// stamp for
// an encrypted protocol) sends every lookup in cleartext. With the tunnel
// up it leaves home that way; in direct mode, or while Tailscale restarts,
// it crosses the hotel network, where it can be read and answered by anyone
// on the path. That fails, unless the plain upstream is a private or
// tailnet address (a resolver at home, reached in the tunnel). An upstream
// for some names only ("[/example.org/]203.0.113.53") is tested the same
// way: those names' lookups are lookups too.

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
)

// minRateLimit is the lowest per-subnet limit (q/s) that a household LAN does
// not hit in normal bursts. 0 (off) is fine on a private LAN.
const minRateLimit = 300

// AdGuardConfig audits /etc/AdGuardHome/config.yaml.
type AdGuardConfig struct {
	ReadConfig func() (io.ReadCloser, error)
}

func (AdGuardConfig) Info() Info {
	return Info{ID: "dns-adguard", Category: "dns", Scope: ScopeRouter, Impact: Health}
}

// adguardDNS is the subset of the dns section this check reads.
type adguardDNS struct {
	port         string
	ratelimit    int
	hasLimit     bool
	upstreams    []string
	fallbacks    []string
	mode         string
	optimistic   string
	subnetLenV4  string
	upstreamFile string // upstream_dns_file: upstreams kept in another file
}

// plaintext lists the entries that send DNS unencrypted to a public
// address or a name. It takes the lists as AdGuard holds them, so an entry
// for some names only ("[/example.org/]203.0.113.53 203.0.113.54") is
// tested through each upstream it names.
func plaintext(list []string) []string {
	var out []string
	for _, entry := range list {
		targets := []string{entry}
		if _, after, ok := strings.Cut(entry, "/]"); ok && strings.HasPrefix(entry, "[/") {
			targets = strings.Fields(after)
		}
		for _, u := range targets {
			if plainUpstream(u) {
				out = append(out, entry)
				break
			}
		}
	}
	return out
}

// plainUpstream reports whether one upstream sends DNS unencrypted to a
// public address or a name.
func plainUpstream(u string) bool {
	lower := strings.ToLower(u)
	switch {
	case u == "", strings.HasPrefix(u, "#"): // a comment, or "use the general upstreams"
		return false
	case strings.HasPrefix(lower, "tls://"), strings.HasPrefix(lower, "https://"),
		strings.HasPrefix(lower, "quic://"), strings.HasPrefix(lower, "h3://"):
		return false
	case strings.HasPrefix(lower, "sdns://"):
		// A DNS stamp says which protocol it is for in its first byte, and
		// 0 is plain DNS. One that cannot be decoded proves nothing.
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(u[len("sdns://"):], "="))
		return err != nil || len(b) == 0 || b[0] == 0
	}
	host := strings.TrimPrefix(strings.TrimPrefix(lower, "udp://"), "tcp://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// A resolver at home or on the LAN is not across the hotel.
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err != nil || config.IsPublic(a.Unmap())
}

// general drops domain-scoped upstreams ("[/lan/]127.0.0.1") and comments:
// they answer only some names, so they are no fallback for the rest.
func general(list []string) []string {
	var out []string
	for _, u := range list {
		if u == "" || strings.HasPrefix(u, "#") || strings.HasPrefix(u, "[/") {
			continue
		}
		out = append(out, u)
	}
	return out
}

func (c AdGuardConfig) Run(context.Context) Outcome {
	expected := fmt.Sprintf("ratelimit 0 or >= %d; more than one upstream or a fallback", minRateLimit)
	f, err := c.ReadConfig()
	if errors.Is(err, fs.ErrNotExist) {
		return skipped("AdGuard Home is not installed")
	}
	if err != nil {
		return Outcome{Status: Warn, Expected: expected, Detail: "cannot read the AdGuard config: " + err.Error()}
	}
	defer f.Close()

	d, err := parseAdGuardDNS(f)
	if err != nil || d.port == "" {
		return Outcome{Status: Warn, Expected: expected, Detail: "no dns section with a port in the AdGuard config; format changed?"}
	}

	limit := "off"
	if d.ratelimit > 0 {
		limit = fmt.Sprintf("%d/s", d.ratelimit)
	}
	ups, falls := general(d.upstreams), general(d.fallbacks)
	value := fmt.Sprintf("ratelimit %s, %d upstream, %d fallback", limit, len(ups), len(falls))

	var problems []string
	status := Pass
	if !d.hasLimit {
		status = Warn
		problems = append(problems, "no ratelimit setting found (AdGuard's default is 20 q/s)")
	} else if d.ratelimit > 0 && d.ratelimit < minRateLimit {
		status = Fail
		scope := "per /" + d.subnetLenV4
		if d.subnetLenV4 == "" {
			scope = "per subnet"
		}
		problems = append(problems, fmt.Sprintf(
			"ratelimit %d q/s %s: all LAN clients share one limit and queries above it are dropped without a reply; "+
				"set Rate limit to 0 in AdGuard Home > Settings > DNS settings", d.ratelimit, scope))
	}
	switch {
	case d.upstreamFile != "":
		status = Worst(status, Warn)
		problems = append(problems, "upstreams are kept in "+d.upstreamFile+", which this check does not read")
	case len(ups) <= 1 && len(falls) == 0:
		status = Worst(status, Warn)
		problems = append(problems, "a single upstream with no fallback: every upstream error reaches apps as SERVFAIL")
	}

	if plain := plaintext(append(append([]string{}, d.upstreams...), d.fallbacks...)); len(plain) > 0 {
		// Cleartext DNS is a protection problem, whatever else is wrong.
		return Outcome{Status: Fail, Value: "plaintext upstream", Expected: expected, Impact: Protection,
			Detail: joinDetail("AdGuard sends lookups unencrypted to "+strings.Join(plain, ", ")+
				": in direct mode or while the tunnel restarts, lookups cross the local network in cleartext, where they can be read or answered by anyone on the path; "+
				"use tls:// or https:// upstreams in AdGuard Home > Settings > DNS settings", strings.Join(problems, "; "))}
	}

	summary := fmt.Sprintf("upstreams %s; fallback %s; mode %s; optimistic cache %s",
		orNone(d.upstreams), orNone(d.fallbacks), orDefault(d.mode, "default"), orDefault(d.optimistic, "default"))
	if status == Pass {
		return Outcome{Status: Pass, Value: value, Expected: expected, Detail: summary}
	}
	return Outcome{Status: status, Value: value, Expected: expected, Detail: strings.Join(problems, "; ") + "; " + summary}
}

// parseAdGuardDNS reads the top-level "dns:" mapping of AdGuard's YAML. It
// only understands the shape AdGuard itself writes: two-space keys, list
// items as "- value" under the key, or an inline "[]".
func parseAdGuardDNS(r io.Reader) (adguardDNS, error) {
	var d adguardDNS
	var inDNS bool
	var list *[]string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			inDNS = strings.TrimSpace(line) == "dns:"
			list = nil
			continue
		}
		if !inDNS {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- ") {
			if list != nil {
				*list = append(*list, strings.Trim(strings.TrimPrefix(trimmed, "- "), `"'`))
			}
			continue
		}
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue // deeper nesting, e.g. edns_client_subnet fields
		}
		key, val, _ := strings.Cut(trimmed, ":")
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		list = nil
		switch key {
		case "port":
			d.port = val
		case "ratelimit":
			n, err := strconv.Atoi(val)
			if err != nil {
				return d, fmt.Errorf("ratelimit %q: %w", val, err)
			}
			d.ratelimit, d.hasLimit = n, true
		case "ratelimit_subnet_len_ipv4":
			d.subnetLenV4 = val
		case "upstream_dns":
			list = &d.upstreams
		case "fallback_dns":
			list = &d.fallbacks
		case "upstream_mode":
			d.mode = val
		case "cache_optimistic":
			d.optimistic = val
		case "upstream_dns_file":
			d.upstreamFile = val
		}
	}
	return d, sc.Err()
}

// AdGuardUpstreams lists the upstreams and fallbacks in AdGuard's config.
func AdGuardUpstreams(r io.Reader) []string {
	d, _ := parseAdGuardDNS(r)
	return append(d.upstreams, d.fallbacks...)
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}
