package checks

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/zach-karlovich/transmog/internal/config"
)

// dnsServer is a minimal UDP DNS server for tests. answers maps a query name
// (without trailing dot) to A/AAAA answers; names not in the map are NXDOMAIN.
func dnsServer(t *testing.T, answers map[string][]netip.Addr) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if req.Unpack(buf[:n]) != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: req.ID, Response: true, Authoritative: true},
				Questions: []dnsmessage.Question{q},
			}
			addrs, known := answers[strings.TrimSuffix(q.Name.String(), ".")]
			if !known {
				resp.RCode = dnsmessage.RCodeNameError
			}
			hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
			for _, a := range addrs {
				switch {
				case a.Is4() && q.Type == dnsmessage.TypeA:
					hdr.Type = dnsmessage.TypeA
					resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: a.As4()}})
				case a.Is6() && q.Type == dnsmessage.TypeAAAA:
					hdr.Type = dnsmessage.TypeAAAA
					resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
				}
			}
			out, err := resp.Pack()
			if err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

var (
	zero4   = netip.MustParseAddr("0.0.0.0")
	zero6   = netip.MustParseAddr("::")
	public1 = netip.MustParseAddr("93.184.215.14")
)

// End to end through Go's real resolver: NXDOMAIN and 0.0.0.0 both count as
// blocked, a real address counts as leaked.
func TestDirectResolverAndClassifyAnswer(t *testing.T) {
	server := dnsServer(t, map[string][]netip.Addr{
		"zeroed.test": {zero4, zero6},
		"real.test":   {public1},
	})
	r := NewDirectResolver(server)
	ctx := context.Background()

	if k := classifyAnswer(r.LookupHost(ctx, "zeroed.test")); k != answerBlocked {
		t.Errorf("0.0.0.0 answer: got %d, want blocked", k)
	}
	if k := classifyAnswer(r.LookupHost(ctx, "missing.test")); k != answerBlocked {
		t.Errorf("NXDOMAIN: got %d, want blocked", k)
	}
	if k := classifyAnswer(r.LookupHost(ctx, "real.test")); k != answerReal {
		t.Errorf("real answer: got %d, want real", k)
	}
}

func TestClassifyAnswer(t *testing.T) {
	tests := []struct {
		name  string
		addrs []string
		err   error
		want  answerKind
	}{
		{"nxdomain", nil, &net.DNSError{IsNotFound: true}, answerBlocked},
		{"servfail", nil, servfail, answerError},
		{"only zeros", []string{"0.0.0.0", "::"}, nil, answerBlocked},
		{"one real among zeros", []string{"0.0.0.0", "93.184.215.14"}, nil, answerReal},
		{"empty answer", nil, nil, answerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyAnswer(tt.addrs, tt.err); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

const control = "example.com"

func TestSinkhole(t *testing.T) {
	blocking := fakeResolver{hosts: map[string][]string{control: {"93.184.215.14"}, "ads.test": {"0.0.0.0"}}}
	leaking := fakeResolver{hosts: map[string][]string{control: {"93.184.215.14"}, "ads.test": {"198.51.100.4"}}}
	// A captive portal answers NXDOMAIN for everything, including the control.
	captive := fakeResolver{}
	erroring := fakeResolver{hosts: map[string][]string{control: {"93.184.215.14"}}, errs: map[string]error{"ads.test": servfail}}
	privateControl := fakeResolver{hosts: map[string][]string{control: {"10.0.0.1"}}}

	tests := []struct {
		name      string
		resolvers []NamedResolver
		want      Status
		detail    string
	}{
		{"blocked on both", []NamedResolver{{"system", blocking}, {"beryl", blocking}}, Pass, "all ad domains blocked"},
		{"leaks on system", []NamedResolver{{"system", leaking}}, Fail, "resolves ad domains"},
		{"captive portal is not a pass", []NamedResolver{{"system", captive}}, Warn, "control domain"},
		{"control answers private IP", []NamedResolver{{"system", privateControl}}, Warn, "control domain"},
		{"lookup errors", []NamedResolver{{"system", erroring}}, Warn, "lookup errors"},
		{"system leaks while beryl blocks", []NamedResolver{{"system", leaking}, {"router 192.168.8.1", blocking}}, Fail,
			"not using the router's DNS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Sinkhole{Resolvers: tt.resolvers, AdDomains: []string{"ads.test"}, ControlDomain: control}
			got := c.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q, want %s containing %q", got.Status, got.Detail, tt.want, tt.detail)
			}
		})
	}
}

func TestSinkholeReportsSkippedResolver(t *testing.T) {
	r := fakeResolver{hosts: map[string][]string{control: {"93.184.215.14"}}}
	c := Sinkhole{Resolvers: []NamedResolver{{"system", r}}, AdDomains: []string{"ads.test"}, ControlDomain: control,
		Skipped: "direct query to the router skipped: not on its LAN"}
	if got := c.Run(context.Background()); !strings.Contains(got.Detail, "skipped") {
		t.Fatalf("detail %q should explain the skipped resolver", got.Detail)
	}
}

func TestResolverIdentity(t *testing.T) {
	quad9 := netip.MustParsePrefix("198.51.100.0/24")
	tests := []struct {
		name string
		r    fakeResolver
		want Status
	}{
		{"allowed CIDR", fakeResolver{hosts: map[string][]string{whoamiName: {"198.51.100.20"}}}, Pass},
		{"PTR suffix", fakeResolver{hosts: map[string][]string{whoamiName: {"203.0.113.5"}},
			ptr: map[string][]string{"203.0.113.5": {"res100.iad.rrdns.pch.net."}}}, Pass},
		{"suffix must match a label boundary", fakeResolver{hosts: map[string][]string{whoamiName: {"203.0.113.5"}},
			ptr: map[string][]string{"203.0.113.5": {"evilpch.net."}}}, Warn},
		// Unrecognized is not evidence of the local network: warn, offer the range.
		{"unrecognized resolver", fakeResolver{hosts: map[string][]string{whoamiName: {"203.0.113.9"}}}, Warn},
		{"private resolver", fakeResolver{hosts: map[string][]string{whoamiName: {"10.0.1.1"}}}, Fail},
		{"lookup fails", fakeResolver{errs: map[string]error{whoamiName: servfail}}, Warn},
		{"garbage answer", fakeResolver{hosts: map[string][]string{whoamiName: {"nonsense"}}}, Warn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ResolverIdentity{Resolver: tt.r, AllowNets: []netip.Prefix{quad9}, PTRSuffixes: []string{"pch.net"}}
			if got := c.Run(context.Background()); got.Status != tt.want {
				t.Fatalf("got %s %q", got.Status, got.Detail)
			}
		})
	}
}

// On the router: AdGuard's upstreams name the operators to recognize, and
// the uplink's own resolver is the evidence for a fail.
func TestResolverIdentityRouter(t *testing.T) {
	cloudflare := fakeResolver{hosts: map[string][]string{whoamiName: {"104.22.108.137"}}}
	hotelLocal := func(ip string) func(context.Context) (netip.Addr, error) {
		return func(context.Context) (netip.Addr, error) { return netip.MustParseAddr(ip), nil }
	}
	tests := []struct {
		name      string
		r         fakeResolver
		upstreams []string
		local     func(context.Context) (netip.Addr, error)
		want      Status
		detail    string
	}{
		{"known operator AdGuard uses", cloudflare, []string{"tls://dns.quad9.net", "https://cloudflare-dns.com/dns-query"}, nil, Pass, "belongs to Cloudflare"},
		{"known operator AdGuard does not use", cloudflare, []string{"tls://dns.quad9.net"}, hotelLocal("198.51.100.4"), Warn, "not the local network's resolver"},
		{"the hotel's resolver answers", fakeResolver{hosts: map[string][]string{whoamiName: {"198.51.100.9"}}}, nil, hotelLocal("198.51.100.4"), Fail, "local network's resolver answers"},
		{"hotel resolver unreachable", fakeResolver{hosts: map[string][]string{whoamiName: {"198.51.100.9"}}}, nil,
			func(context.Context) (netip.Addr, error) { return netip.Addr{}, servfail }, Warn, "could not be asked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ResolverIdentity{Resolver: tt.r, Upstreams: func() []string { return tt.upstreams }, Local: tt.local}
			got := c.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q", got.Status, got.Detail)
			}
			if got.Status == Warn && (got.Fix == nil || got.Fix.Key != "dns.resolver_cidrs") {
				t.Errorf("an unrecognized resolver offers its range: %+v", got.Fix)
			}
		})
	}
}

// A hotel resolver that forwards to an allowed operator answers from that
// operator's range, so on the router the allowlist alone must not pass it.
func TestResolverIdentityAllowedRangeBehindTheHotel(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	r := fakeResolver{hosts: map[string][]string{whoamiName: {"198.51.100.20"}},
		ptr: map[string][]string{"198.51.100.20": {"res100.iad.rrdns.pch.net."}}}
	local := func(ip string) func(context.Context) (netip.Addr, error) {
		return func(context.Context) (netip.Addr, error) { return netip.MustParseAddr(ip), nil }
	}
	unreachable := func(context.Context) (netip.Addr, error) { return netip.Addr{}, servfail }
	tests := []struct {
		name      string
		profile   config.Profile
		upstreams []string
		local     func(context.Context) (netip.Addr, error)
		want      Status
		detail    string
	}{
		{"the hotel resolves from the same range", config.ProfileHome, nil, local("198.51.100.4"), Warn, "cannot be told"},
		{"AdGuard uses that operator", config.ProfileHome, []string{"tls://dns.quad9.net"}, local("198.51.100.4"), Pass, "belongs to Quad9"},
		{"the hotel resolves from elsewhere", config.ProfileHome, nil, local("203.0.113.4"), Pass, "not the local network's resolver"},
		{"the hotel resolver cannot be asked", config.ProfileHome, nil, unreachable, Pass, "could not be asked"},
		{"no tunnel: the local resolver is expected", config.ProfileNone, nil, local("198.51.100.4"), Pass, "matches 198.51.100.0/24"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ResolverIdentity{Resolver: r, AllowNets: allowed, Profile: tt.profile,
				Upstreams: func() []string { return tt.upstreams }, Local: tt.local}
			got := c.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q", got.Status, got.Detail)
			}
			if got.Status == Pass && !strings.Contains(got.Detail, "plaintext") {
				t.Errorf("a pass states the plaintext-fallback limit: %q", got.Detail)
			}
			if got.Fix != nil {
				t.Errorf("an allowed range is not offered again: %+v", got.Fix)
			}
		})
	}
}

// Every resolver pass must carry the known limitation.
func TestResolverIdentityPassStatesLimit(t *testing.T) {
	c := ResolverIdentity{Resolver: fakeResolver{hosts: map[string][]string{whoamiName: {"198.51.100.20"}}},
		AllowNets: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	if got := c.Run(context.Background()); !strings.Contains(got.Detail, "plaintext") {
		t.Fatalf("pass detail must state the plaintext-fallback limit: %q", got.Detail)
	}
}

func TestPlexDirect(t *testing.T) {
	name := "100-101-102-103." + plexDirectHash + ".plex.direct"
	good := fakeResolver{hosts: map[string][]string{name: {"100.101.102.103"}}}
	tests := []struct {
		name      string
		resolvers []NamedResolver
		nas       netip.Addr
		want      Status
		detail    string
	}{
		{"resolves to NAS", []NamedResolver{{"system", good}, {"beryl", good}}, nasIP, Pass, "resolves to the NAS"},
		{"rebind protection", []NamedResolver{{"system", fakeResolver{}}}, nasIP, Fail, "Whitelist the plex.direct domain"},
		{"rebind protection zeroes", []NamedResolver{{"system", fakeResolver{hosts: map[string][]string{name: {"0.0.0.0"}}}}}, nasIP, Fail, "rebind"},
		{"rewritten", []NamedResolver{{"system", fakeResolver{hosts: map[string][]string{name: {"198.51.100.1"}}}}}, nasIP, Fail, "rewritten"},
		{"servfail", []NamedResolver{{"system", fakeResolver{errs: map[string]error{name: servfail}}}}, nasIP, Warn, "lookup failed"},
		{"blocked only on the router is attributed", []NamedResolver{{"system", good}, {"router 192.168.8.1", fakeResolver{}}}, nasIP, Fail,
			"router 192.168.8.1: blocked"},
		{"no NAS configured", []NamedResolver{{"system", good}}, netip.Addr{}, Skip, ""},
		{"IPv6 NAS", []NamedResolver{{"system", good}}, netip.MustParseAddr("fd7a:115c:a1e0::1"), Skip, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PlexDirect{Resolvers: tt.resolvers, NAS: tt.nas}.Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q", got.Status, got.Detail)
			}
		})
	}
}

func TestPrivateRelay(t *testing.T) {
	tests := []struct {
		name string
		r    fakeResolver
		want Status
	}{
		{"both blocked (NXDOMAIN)", fakeResolver{hosts: map[string][]string{control: {"198.51.100.9"}}}, Pass},
		{"blocked with 0.0.0.0", fakeResolver{hosts: map[string][]string{control: {"198.51.100.9"},
			"mask.icloud.com": {"0.0.0.0"}, "mask-h2.icloud.com": {"0.0.0.0"}}}, Pass},
		{"allowed", fakeResolver{hosts: map[string][]string{control: {"198.51.100.9"},
			"mask.icloud.com": {"17.248.169.199"}, "mask-h2.icloud.com": {"17.248.169.165"}}}, Warn},
		{"one allowed", fakeResolver{hosts: map[string][]string{control: {"198.51.100.9"}, "mask-h2.icloud.com": {"17.248.169.165"}}}, Warn},
		{"lookup error", fakeResolver{hosts: map[string][]string{control: {"198.51.100.9"}}, errs: map[string]error{"mask.icloud.com": servfail}}, Warn},
		// No positive control: a resolver that answers nothing blocks nothing.
		{"resolver answers nothing", fakeResolver{}, Warn},
		{"control name is sinkholed too", fakeResolver{hosts: map[string][]string{control: {"0.0.0.0"}}}, Warn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PrivateRelay{Resolver: NamedResolver{"beryl", tt.r}, Control: control}.Run(context.Background())
			if got.Status != tt.want {
				t.Fatalf("got %s %q", got.Status, got.Detail)
			}
		})
	}
}
