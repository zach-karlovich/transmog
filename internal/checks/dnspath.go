package checks

// dns-path: does this machine send its DNS queries to the router?
//
// A pass proves: every nameserver in /etc/resolv.conf is the router's LAN
// address. On macOS this file mirrors the primary network service's DNS.
//
// A pass does NOT prove: that apps use the system resolver. Browsers with DoH
// enabled and apps with hardcoded resolvers bypass it (v1 browser checks).
// On macOS it also does not show per-domain "scoped" resolvers that VPN apps
// register with mDNSResponder (only `scutil --dns` shows those, and CLAUDE.md
// rules out parsing command output). dns-sinkhole and dns-resolver cover the
// gap behaviorally: they test what the system resolver actually answers.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// DNSPath compares the system's configured nameservers with the router.
type DNSPath struct {
	Router netip.Addr
	// ReadResolvConf returns the contents of /etc/resolv.conf.
	ReadResolvConf func() (io.ReadCloser, error)
	// Guessed: Router is only the default gateway (router_lan_ip not set),
	// so a different DNS server is reported, not judged.
	Guessed bool
}

func (DNSPath) Info() Info {
	return Info{ID: "dns-path", Category: "dns", Scope: ScopeClient}
}

func (c DNSPath) Run(context.Context) Outcome {
	expected := c.Router.String()
	f, err := c.ReadResolvConf()
	if err != nil {
		return Outcome{Status: Warn, Expected: expected, Detail: "cannot read resolver config: " + err.Error()}
	}
	defer f.Close()

	servers, err := parseNameservers(f)
	if err != nil {
		return Outcome{Status: Warn, Expected: expected, Detail: "cannot parse resolver config: " + err.Error()}
	}
	value := strings.Join(servers, ", ")

	var others []string
	for _, s := range servers {
		if s != expected {
			others = append(others, s)
		}
	}
	switch {
	case len(servers) == 0:
		return Outcome{Status: Warn, Value: "none", Expected: expected, Detail: "no nameservers configured"}
	case len(others) > 0 && c.Guessed:
		return Outcome{Status: Skip, Value: value, Expected: expected, Detail: fmt.Sprintf(
			"DNS goes to %s; router_lan_ip is not set, so there is no router to compare with",
			strings.Join(others, ", "))}
	case len(others) > 0:
		return Outcome{Status: Warn, Value: value, Expected: expected, Detail: fmt.Sprintf(
			"DNS goes to %s, not the router: ad blocking and DNS privacy results describe that resolver",
			strings.Join(others, ", "))}
	}
	return Outcome{Status: Pass, Value: value, Expected: expected,
		Detail: "the configured DNS server is the router; apps can still bypass it (iCloud Private Relay, browser DNS-over-HTTPS), so dns-sinkhole compares real answers"}
}

// ParseNameservers returns the nameserver entries of a resolv.conf.
func ParseNameservers(r io.Reader) ([]string, error) { return parseNameservers(r) }

// parseNameservers returns the "nameserver" entries of a resolv.conf,
// without any IPv6 zone suffix.
func parseNameservers(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			addr, err := netip.ParseAddr(f[1])
			if err != nil {
				continue
			}
			out = append(out, addr.WithZone("").String())
		}
	}
	return out, sc.Err()
}
