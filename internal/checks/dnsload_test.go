package checks

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestUDPExchange(t *testing.T) {
	server := dnsServer(t, map[string][]netip.Addr{"real.test": {public1}})
	ex := UDPExchange(server, time.Second)
	ctx := context.Background()

	if rc, err := ex(ctx, "real.test"); err != nil || rc != dnsmessage.RCodeSuccess {
		t.Errorf("real.test: got %v, %v; want success", rc, err)
	}
	if rc, err := ex(ctx, "missing.test"); err != nil || rc != dnsmessage.RCodeNameError {
		t.Errorf("missing.test: got %v, %v; want NXDOMAIN", rc, err)
	}
}

// A server that reads queries and never answers is a silent drop.
func TestUDPExchangeNoReply(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	ex := UDPExchange(netip.MustParseAddrPort(pc.LocalAddr().String()), 200*time.Millisecond)
	if _, err := ex(context.Background(), "real.test"); !errors.Is(err, errNoReply) {
		t.Fatalf("got %v, want no reply", err)
	}
}

// fakeExchange answers from a function of the query name and a counter.
func fakeExchange(f func(n int64, name string) (dnsmessage.RCode, error)) DNSExchange {
	var n atomic.Int64
	return func(_ context.Context, name string) (dnsmessage.RCode, error) {
		return f(n.Add(1), name)
	}
}

// rateLimited answers the first limit queries and drops the rest, like
// AdGuard's ratelimit does within one second.
func rateLimited(limit int64) DNSExchange {
	return fakeExchange(func(n int64, _ string) (dnsmessage.RCode, error) {
		if n > limit {
			return 0, errNoReply
		}
		return dnsmessage.RCodeSuccess, nil
	})
}

// servfailUpstream answers burst names and SERVFAILs every k-th uncached name.
func servfailUpstream(every int64) DNSExchange {
	var up atomic.Int64
	return func(_ context.Context, name string) (dnsmessage.RCode, error) {
		if strings.HasPrefix(name, "tm-") && up.Add(1)%every == 0 {
			return dnsmessage.RCodeServerFailure, nil
		}
		return dnsmessage.RCodeSuccess, nil
	}
}

func TestDNSReliability(t *testing.T) {
	healthy := fakeExchange(func(int64, string) (dnsmessage.RCode, error) { return dnsmessage.RCodeSuccess, nil })
	dead := fakeExchange(func(int64, string) (dnsmessage.RCode, error) { return 0, errNoReply })

	tests := []struct {
		name   string
		net    Network
		ex     DNSExchange
		want   Status
		detail string
	}{
		{"healthy", lanNet(), healthy, Pass, "all 40 queries sent at once answered"},
		{"rate limit drops the burst", lanNet(), rateLimited(20), Fail, "20 of 40 queries sent at once got no reply"},
		{"one upstream SERVFAIL", lanNet(), servfailUpstream(12), Warn, "SERVFAIL x1"},
		{"frequent upstream SERVFAIL", lanNet(), servfailUpstream(2), Fail, "SERVFAIL x3"},
		{"resolver answers nothing", lanNet(), dead, Fail, "answered none"},
		{"not on the router's LAN", hotelNet(), healthy, Skip, "not on the router's LAN"},
		{"on the router", Network{OnRouter: true}, healthy, Pass, "answered"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := DNSReliability{Net: tt.net, Exchange: tt.ex, BurstNames: DefaultBurstNames,
				Upstream: 12, UpstreamSuffix: "example.com"}
			got := c.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q (%s), want %s containing %q", got.Status, got.Value, got.Detail, tt.want, tt.detail)
			}
		})
	}
}

// Uncached queries are named tm-<random>.<suffix> so no cache can answer them.
func TestDNSReliabilityUpstreamNamesAreFresh(t *testing.T) {
	seen := map[string]bool{}
	ex := func(_ context.Context, name string) (dnsmessage.RCode, error) {
		if strings.HasPrefix(name, "tm-") {
			if seen[name] || !strings.HasSuffix(name, ".example.com") {
				t.Errorf("bad or repeated uncached name %q", name)
			}
			seen[name] = true
		}
		return dnsmessage.RCodeSuccess, nil
	}
	c := DNSReliability{Net: lanNet(), Exchange: ex, Upstream: 5, UpstreamSuffix: "example.com"}
	c.Run(context.Background())
	if len(seen) != 5 {
		t.Fatalf("got %d uncached names, want 5", len(seen))
	}
}

// A dead upstream stops after upstreamFailLimit queries instead of waiting
// out every one.
func TestDNSReliabilityStopsEarly(t *testing.T) {
	var upstream atomic.Int64
	ex := func(_ context.Context, name string) (dnsmessage.RCode, error) {
		if strings.HasPrefix(name, "tm-") {
			upstream.Add(1)
			return 0, errNoReply
		}
		return dnsmessage.RCodeSuccess, nil
	}
	c := DNSReliability{Net: lanNet(), Exchange: ex, BurstNames: []string{"a.test"}, Upstream: 12, UpstreamSuffix: "example.com"}
	if got := c.Run(context.Background()); got.Status != Fail {
		t.Fatalf("got %s, want fail", got.Status)
	}
	if n := upstream.Load(); n != upstreamFailLimit {
		t.Fatalf("sent %d uncached queries, want %d", n, upstreamFailLimit)
	}
}

// The shape AdGuard Home 0.107 writes, trimmed.
const adguardYAML = `http:
  address: 0.0.0.0:3000
dns:
  bind_hosts:
    - 0.0.0.0
  port: 3053
  ratelimit: %LIMIT%
  ratelimit_subnet_len_ipv4: 24
  upstream_dns:
    - tls://dns.quad9.net
%MORE%  bootstrap_dns:
    - 9.9.9.9
  fallback_dns: %FALLBACK%
  upstream_mode: load_balance
  edns_client_subnet:
    custom_ip: ""
    enabled: false
  cache_optimistic: false
tls:
  enabled: false
`

func adguardConfig(limit, more, fallback string) func() (io.ReadCloser, error) {
	s := strings.NewReplacer("%LIMIT%", limit, "%MORE%", more, "%FALLBACK%", fallback).Replace(adguardYAML)
	return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
}

func TestAdGuardConfig(t *testing.T) {
	// DNS stamps: the first byte is the protocol (0 plain DNS, 2 DoH),
	// then eight bytes of properties and a length-prefixed address.
	plainStamp := "sdns://" + base64.RawURLEncoding.EncodeToString(append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 12}, "203.0.113.53"...))
	dohStamp := "sdns://" + base64.RawURLEncoding.EncodeToString(append([]byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 12}, "203.0.113.53"...))
	tests := []struct {
		name   string
		read   func() (io.ReadCloser, error)
		want   Status
		detail string
	}{
		{"GL default ratelimit", adguardConfig("20", "", "[]"), Fail, "ratelimit 20 q/s per /24"},
		{"off but single upstream", adguardConfig("0", "", "[]"), Warn, "single upstream with no fallback"},
		{"off with fallback", adguardConfig("0", "", "\n    - https://dns.example/dns-query"), Pass, "fallback https://dns.example/dns-query"},
		{"high limit, two upstreams", adguardConfig("1000", "    - https://dns.example/dns-query\n", "[]"), Pass,
			"upstreams tls://dns.quad9.net, https://dns.example/dns-query"},
		// A domain-scoped upstream answers only its names: no fallback for the rest.
		{"one general upstream plus a domain-scoped one", adguardConfig("0", "    - '[/lan/]127.0.0.1:53'\n", "[]"), Warn, "single upstream with no fallback"},
		// Cleartext DNS to a public resolver is a protection failure; to a home resolver it is not.
		{"plaintext upstream", adguardConfig("0", "    - 9.9.9.9\n", "[]"), Fail, "AdGuard sends lookups unencrypted to 9.9.9.9"},
		{"plaintext fallback by name", adguardConfig("0", "    - https://dns.example/dns-query\n", "\n    - udp://dns.google:53"), Fail, "udp://dns.google:53"},
		{"plain resolver at home", adguardConfig("0", "    - 100.64.0.53\n", "[]"), Pass, "upstreams tls://dns.quad9.net, 100.64.0.53"},
		// An upstream for some names only still carries those names' lookups.
		{"plaintext for one domain", adguardConfig("0", "    - https://dns.example/dns-query\n    - '[/example.org/]203.0.113.53'\n", "[]"), Fail,
			"AdGuard sends lookups unencrypted to [/example.org/]203.0.113.53"},
		{"plaintext second upstream for one domain", adguardConfig("0", "    - https://dns.example/dns-query\n    - '[/example.org/]tls://dns.example 203.0.113.53'\n", "[]"), Fail,
			"[/example.org/]tls://dns.example 203.0.113.53"},
		{"encrypted, local and default upstreams for some domains", adguardConfig("0",
			"    - https://dns.example/dns-query\n    - '[/example.org/]tls://dns.example'\n    - '[/lan/]192.168.8.1'\n    - '[/example.net/]#'\n    - '# a comment'\n", "[]"), Pass, ""},
		// A stamp names its protocol: plain DNS in one is still plain DNS.
		{"stamp for plain DNS", adguardConfig("0", "    - "+plainStamp+"\n", "[]"), Fail, "AdGuard sends lookups unencrypted to sdns://"},
		{"stamp for DNS over HTTPS", adguardConfig("0", "    - "+dohStamp+"\n", "[]"), Pass, ""},
		{"stamp that cannot be decoded", adguardConfig("0", "    - sdns://!!\n", "[]"), Fail, "sdns://!!"},
		{"not installed", func() (io.ReadCloser, error) { return nil, fs.ErrNotExist }, Skip, "not installed"},
		{"unreadable", func() (io.ReadCloser, error) { return nil, fs.ErrPermission }, Warn, "cannot read"},
		{"no dns section", func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("http:\n  x: 1\n")), nil }, Warn, "no dns section"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AdGuardConfig{ReadConfig: tt.read}.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q (%s), want %s containing %q", got.Status, got.Value, got.Detail, tt.want, tt.detail)
			}
		})
	}
}
