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
	ipv6Pattern = regexp.MustCompile(`\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}\b`)
)

// MaskPublicIPs rewrites public IPv4 addresses as a.b.x.x and public IPv6
// addresses as their first two groups followed by ":x".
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
		a, err := netip.ParseAddr(m)
		if err != nil || !a.Is6() || !config.IsPublic(a) {
			return m
		}
		p := strings.SplitN(m, ":", 3)
		return p[0] + ":" + p[1] + ":x"
	})
}

// MaskResult masks the human-readable fields of one result.
func MaskResult(r *Result) {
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
