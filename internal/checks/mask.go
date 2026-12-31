package checks

// Masking public addresses on the status page, for a router lent to someone
// else: anyone on its LAN can open the page, and the home IP is personal.
// Only public addresses are masked; LAN and tailnet addresses stay, since
// they are what you need when diagnosing.

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
)

var (
	ipv4Pattern = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	// An IPv6 address or prefix. There is no closing word boundary: a
	// prefix such as 2001:db8:1::/48 ends in "::", which has none, and with
	// one the match stopped at "2001:db8:1" and the prefix was left as it was.
	ipv6Pattern = regexp.MustCompile(`\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?`)
)

// MaskPublicIPs rewrites public IPv4 addresses as a.b.x.x and public IPv6
// addresses as their first two groups followed by ":x". An IPv6 prefix
// keeps its length: 2001:db8:x/48.
func MaskPublicIPs(s string) string {
	s = ipv4Pattern.ReplaceAllStringFunc(s, func(m string) string {
		a, err := netip.ParseAddr(m)
		if err != nil || !config.IsPublic(a) {
			return m
		}
		p := strings.Split(m, ".")
		return p[0] + "." + p[1] + ".x.x"
	})
	return ipv6Pattern.ReplaceAllStringFunc(s, func(m string) string {
		addr, bits, isPrefix := strings.Cut(m, "/")
		tail := ""
		a, err := netip.ParseAddr(addr)
		if err != nil && !isPrefix && strings.HasSuffix(addr, ":") && !strings.HasSuffix(addr, "::") {
			// "2001:db8::1: and so on": the last colon is punctuation.
			addr, tail = addr[:len(addr)-1], ":"
			a, err = netip.ParseAddr(addr)
		}
		if err != nil || !a.Is6() || !config.IsPublic(a) {
			return m
		}
		p := strings.SplitN(addr, ":", 3)
		out := p[0] + ":" + p[1] + ":x"
		if isPrefix {
			out += "/" + bits
		}
		return out + tail
	})
}

// MaskResult masks the human-readable fields of one result.
func MaskResult(r *Result) {
	if r.ID == "dns-resolver" {
		// The value is "address (reverse name)", and the reverse name of a
		// home connection spells the address out.
		r.Value, _, _ = strings.Cut(r.Value, " (")
	}
	r.Value = MaskPublicIPs(r.Value)
	r.Detail = MaskPublicIPs(r.Detail)
	r.Expected = MaskPublicIPs(r.Expected)
	if r.Fix != nil {
		f := *r.Fix
		f.Value = MaskPublicIPs(f.Value)
		r.Fix = &f
	}
}

// MaskReport masks everything a report shows that may hold a public
// address or a place: results, the uplink and config errors. The verdict
// and posture are computed from the masked results when the report is
// written (see Report.MarshalJSON), so they come out masked too.
func MaskReport(r *Report) {
	for i := range r.Results {
		MaskResult(&r.Results[i])
	}
	MaskUplink(r.Uplink)
	for i, e := range r.ConfigErrors {
		r.ConfigErrors[i] = MaskPublicIPs(e)
	}
	r.ExpectedSource = MaskPublicIPs(r.ExpectedSource)
}

// MaskUplink hides the Wi-Fi network name, which says where the router has
// been, keeping its first letter so a run can still be told apart. A public
// gateway address (a modem in bridge mode) is masked like any other.
func MaskUplink(u *Uplink) {
	if u == nil {
		return
	}
	u.Gateway = MaskPublicIPs(u.Gateway)
	if u.SSID == "" {
		return
	}
	r := []rune(strings.TrimSpace(u.SSID))
	if len(r) == 0 {
		return
	}
	u.SSID = string(r[0]) + "…"
}
