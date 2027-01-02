// Package config loads and validates config.local.json.
//
// Every setting is optional. An empty file, or no file at all, is a valid
// config: transmog then reports what it can see and skips what needs
// site-specific values.
//
// Validation enforces the project's safety rule in code: every host we probe
// directly (NAS, exit node, ACL targets) must be a tailnet address, inside a
// subnet a tailnet node advertises (tailnet_routes), or the router's LAN
// address, so a typo can never point a probe at the hotel or upstream
// network. Targets must be IP literals: a hostname would add a DNS lookup
// that an attacker on the path could spoof.
//
// Routing alone cannot prove a probe reaches home (a router not on the
// tailnet forwards 100.x to its WAN; subnet routes are private ranges a
// hotel may reuse). The checks therefore prove the NAS's identity
// (nas.plex_machine_id) before probing anything else; without it, those
// probes skip.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
)

// Profile is the expected egress path.
type Profile string

const (
	// ProfileHome: the exit node at home is on; the public IP must be the
	// home IP.
	ProfileHome Profile = "home"
	// ProfileDirect: a tunnel exists but the exit node is off; traffic
	// leaves through the local network.
	ProfileDirect Profile = "direct"
	// ProfileNone: no tunnel is expected at all. Tunnel checks skip, and
	// the public IP is reported, not judged.
	ProfileNone Profile = "none"
	// ProfileUnset: automatic. Each run resolves it from the router's exit
	// node setting or tailscaled; with neither, it is none.
	ProfileUnset Profile = ""
)

// ParseProfile validates a profile name from config or a flag. "auto" is
// accepted as a spelling of the empty (automatic) profile.
func ParseProfile(s string) (Profile, error) {
	switch p := Profile(strings.ToLower(strings.TrimSpace(s))); p {
	case ProfileHome, ProfileDirect, ProfileNone, ProfileUnset:
		return p, nil
	case "auto":
		return ProfileUnset, nil
	}
	return ProfileUnset, fmt.Errorf("unknown egress profile %q (want home, direct, none or auto)", s)
}

// Tailnet address ranges assigned by Tailscale.
var (
	TailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	TailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailnet reports whether a is a Tailscale-assigned address.
func IsTailnet(a netip.Addr) bool {
	return TailnetV4.Contains(a) || TailnetV6.Contains(a)
}

// Config mirrors config.local.json. String fields hold what the user wrote;
// the parsed forms (json:"-") are filled by Load after validation.
type Config struct {
	ExpectedEgress string `json:"expected_egress"`
	HomeIP         string `json:"home_ip"`
	HomeIPv6Prefix string `json:"home_ipv6_prefix"`
	// ExitIPs are the public addresses, or ranges, that traffic may come
	// out at: a VPN's exits, an exit node's address. A computer of its own
	// judges by them, and home_ip and home_ipv6_prefix count as approved
	// too, so one file serves the router and a computer. Numbers only,
	// never names.
	ExitIPs     []string `json:"exit_ips,omitempty"`
	RouterLANIP string   `json:"router_lan_ip"`
	RouterMAC   string   `json:"router_mac"`
	// TailnetRoutes are subnets a tailnet node at home advertises as a
	// subnet router, exactly as shown in the Tailscale admin console.
	TailnetRoutes []string `json:"tailnet_routes"`

	NAS      NAS      `json:"nas"`
	ExitNode ExitNode `json:"exit_node"`
	ACL      ACL      `json:"acl"`
	DNS      DNS      `json:"dns"`
	Egress   Egress   `json:"egress"`
	Speed    Speed    `json:"speed"`
	// KillSwitch (router only) drops LAN traffic whenever an exit node is
	// set but Tailscale is not carrying it. Off by default: the trade is no
	// internet at all while the tunnel is down, instead of unprotected
	// internet that lan-leak and fail-closed report.
	KillSwitch bool `json:"kill_switch"`
	Page       Page `json:"page"`
	// Services are the user's own gear to check, beyond Plex: a Pi, a Home
	// Assistant box, a second NAS. See Service.
	Services []Service `json:"services"`

	Profile  Profile      `json:"-"`
	HomeAddr netip.Addr   `json:"-"` // zero if unset
	HomeV6   netip.Prefix `json:"-"` // zero if unset
	// RouterAddr is router_lan_ip; when that is empty, the router's own
	// LAN address on the router (see SetRouterDetector), else the GL.iNet
	// factory address. A laptop never guesses it from the network it is on.
	RouterAddr  netip.Addr       `json:"-"`
	RouterFrom  string           `json:"-"` // "config", or where RouterAddr came from
	ACLBlocked  []netip.AddrPort `json:"-"`
	ResolverNet []netip.Prefix   `json:"-"`
	RoutedNets  []netip.Prefix   `json:"-"`
	// Exits is everything approved as an exit: exit_ips, home_ip and
	// home_ipv6_prefix.
	Exits []netip.Prefix `json:"-"`
	// ApprovedResolvers is dns.resolver_cidrs as the file gives it, without
	// the defaults: the resolvers a person approved. A computer of its own
	// judges by these, since the defaults name the router's upstreams.
	ApprovedResolvers []netip.Prefix `json:"-"`
}

// NamesRouter reports whether the config names a travel router
// (router_lan_ip or router_mac). Off the router that is what tells a
// laptop behind one from a computer judged on its own.
func (c *Config) NamesRouter() bool { return c.RouterLANIP != "" || c.RouterMAC != "" }

// Exit range limits: an approved range wider than this approves too much
// of the internet to mean anything.
const (
	minExitBitsV4 = 16
	minExitBitsV6 = 32
)

// homeV6TooWide says that home_ipv6_prefix is wider than an approved exit
// may be. The router still reads it as written; as an approved exit on a
// computer it would approve too much (see ParseExit).
func (c *Config) homeV6TooWide() bool {
	return c.HomeV6.IsValid() && c.HomeV6.Addr().Is6() && c.HomeV6.Bits() < minExitBitsV6
}

// ParseExit reads one exit_ips entry: a public address or a range, IPv4 or
// IPv6, as numbers.
func ParseExit(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		a, addrErr := netip.ParseAddr(strings.TrimSpace(s))
		if addrErr != nil {
			return netip.Prefix{}, errors.New("must be an IP address or a range like 203.0.113.0/24, as numbers")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	switch a := p.Addr(); {
	case !IsPublic(a):
		return netip.Prefix{}, errors.New("must be a public address, not a private, tailnet or reserved one")
	case a.Is4() && p.Bits() < minExitBitsV4:
		return netip.Prefix{}, fmt.Errorf("must be /%d or narrower: a wider range approves too much to mean anything", minExitBitsV4)
	case a.Is6() && p.Bits() < minExitBitsV6:
		return netip.Prefix{}, fmt.Errorf("must be /%d or narrower: a wider range approves too much to mean anything", minExitBitsV6)
	}
	return p, nil
}

// NAS is a home server running Plex, reached over the tailnet.
type NAS struct {
	Host          string `json:"host"`
	PlexPort      int    `json:"plex_port"`
	PlexMachineID string `json:"plex_machine_id"`
	// BlockedPorts are services known to listen on the NAS (SSH, SMB, the
	// admin page) that the ACL must block. A real listener that times out is strong
	// proof the ACL is filtering. nil means the defaults; [] means none.
	BlockedPorts []int `json:"blocked_ports"`

	Addr netip.Addr `json:"-"`
}

// Service is one piece of the user's own gear to probe over the tailnet.
//
// Probe types, and the fields each one uses:
//   - ping:    host only. A reply passes; the method used is reported.
//   - tcp:     host, port. A connection passes.
//   - http:    host, port, path, status, contains, https. The status (200 by
//     default) and, when set, the text in the first 4 KB must match.
//   - blocked: host, port. The ACL must drop it (a timeout). It needs a tcp
//     or http service on the same host as its positive control, since a
//     timeout alone cannot tell "blocked" from "host is down".
type Service struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	Probe    string `json:"probe"`
	Port     int    `json:"port,omitempty"`
	Path     string `json:"path,omitempty"`
	Status   int    `json:"status,omitempty"`
	Contains string `json:"contains,omitempty"`
	HTTPS    bool   `json:"https,omitempty"`

	Addr netip.Addr `json:"-"`
}

// Probe types for Service.Probe.
const (
	ProbePing    = "ping"
	ProbeTCP     = "tcp"
	ProbeHTTP    = "http"
	ProbeBlocked = "blocked"
)

// Limits for services, so a config stays readable and a run stays short.
const (
	MaxServices    = 16
	maxServiceName = 24
	maxContains    = 64
)

// ExitNode is the exit node at home. The ACL allows it as an exit node only.
type ExitNode struct {
	Host         string `json:"host"`
	BlockedPorts []int  `json:"blocked_ports"`

	Addr netip.Addr `json:"-"`
}

// ACL lists extra "ip:port" targets the router must not reach.
type ACL struct {
	Blocked []string `json:"blocked"`
}

// DNS configures the DNS checks.
type DNS struct {
	AdDomains           []string `json:"ad_domains"`
	ControlDomain       string   `json:"control_domain"`
	ResolverCIDRs       []string `json:"resolver_cidrs"`
	ResolverPTRSuffixes []string `json:"resolver_ptr_suffixes"`
	// ExpectFiltered says DNS is meant to be filtered on a computer of its
	// own, which turns its ad-blocking and Private Relay rows on. The
	// router always has them.
	ExpectFiltered bool `json:"expect_filtered,omitempty"`
}

// Egress lists the public IP observers used for the quorum.
type Egress struct {
	ObserversV4 []Observer `json:"observers_v4"`
	ObserversV6 []Observer `json:"observers_v6"`
}

// Observer is one public "what is my IP" endpoint.
type Observer struct {
	URL string `json:"url"`
	// Operator names who runs it. Quorum counts distinct operators, so two
	// endpoints behind the same company never out-vote a third.
	Operator string `json:"operator"`
	// Format is "text" (body is the IP) or "trace" (Cloudflare key=value).
	Format string `json:"format"`
}

// Page configures the status page.
type Page struct {
	// MaskIPs shows public addresses as a.b.x.x on the page (and in stored
	// runs), for a router lent to someone else. The CLI shows them in full.
	MaskIPs bool `json:"mask_ips"`
}

// Speed configures the opt-in throughput test.
type Speed struct {
	URL          string  `json:"url"`
	Min4KMbps    float64 `json:"min_4k_mbps"`
	Min1080pMbps float64 `json:"min_1080p_mbps"`
}

// Defaults. Each one is overridable in config.local.json.
var (
	defaultPlexPort = 32400
	// Common NAS admin ports: SSH, SMB, and 5000/5001, the web admin ports
	// several NAS systems use. A deliberate choice: a port that really
	// listens and still times out is strong proof the ACL filters. Set
	// nas.blocked_ports to match your own NAS.
	defaultNASBlocked  = []int{22, 445, 5000, 5001}
	defaultExitBlocked = []int{22} // SSH on the exit node
	// Ad-serving hostnames that mainstream blocklists (AdGuard DNS filter)
	// block. Not bare googlesyndication.com: lists block its ad servers, not
	// the apex (verified 2026-09-23 against AdGuard DNS filter).
	defaultAdDomains     = []string{"doubleclick.net", "pagead2.googlesyndication.com"}
	defaultControlDomain = "example.com" // IANA-reserved, never on blocklists
	// Quad9's resolvers query authoritative servers from WoodyNet (Packet
	// Clearing House) space, often without reverse DNS. Verified 2026-09-23
	// from the router: whoami.akamai.net answered 74.63.17.x (74.63.16.0/20,
	// WoodyNet). Other Quad9 sites may use other WoodyNet/PCH ranges; the
	// resolver check prints the IP so a new range can be added to config.
	//
	// Cloudflare (DoH at cloudflare-dns.com, the second upstream that keeps
	// DNS answering when Quad9's DoT drops a connection) queries from its own
	// published ranges (cloudflare.com/ips-v4, fetched 2026-09-25). Seen from
	// the router: whoami.akamai.net answered from 104.16.0.0/13. A resolver
	// in these ranges is Cloudflare's, whoever pointed at it.
	defaultResolverCIDRs = append([]string{"74.63.16.0/20"}, cloudflareV4...)
	cloudflareV4         = []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	}
	defaultPTRSuffixes = []string{"quad9.net", "pch.net"}

	defaultObserversV4 = []Observer{
		{URL: "https://www.cloudflare.com/cdn-cgi/trace", Operator: "cloudflare", Format: "trace"},
		{URL: "https://api.ipify.org", Operator: "ipify", Format: "text"},
		{URL: "https://ifconfig.me/ip", Operator: "ifconfig.me", Format: "text"},
	}
	defaultObserversV6 = []Observer{
		{URL: "https://www.cloudflare.com/cdn-cgi/trace", Operator: "cloudflare", Format: "trace"},
		{URL: "https://api6.ipify.org", Operator: "ipify", Format: "text"},
		{URL: "https://ifconfig.me/ip", Operator: "ifconfig.me", Format: "text"},
	}

	defaultSpeedURL     = "https://speed.cloudflare.com"
	defaultMin4KMbps    = 50.0 // Plex 4K direct play is commonly 40-60 Mbps
	defaultMin1080pMbps = 12.0 // high-bitrate 1080p
)

// FallbackRouterLANIP is the GL.iNet factory LAN address, used when
// router_lan_ip is empty and no detector is installed (a laptop) or it
// finds nothing.
const FallbackRouterLANIP = "192.168.8.1"

// FallbackRouterFrom is RouterFrom for FallbackRouterLANIP.
const FallbackRouterFrom = "default (GL.iNet factory address)"

// RouterDetector finds the router's own LAN address when router_lan_ip is
// empty; from says how ("br-lan", "uci network.lan.ipaddr"). It is only
// installed on the router: a laptop's default gateway says nothing about
// which router it is, and validation must not depend on where a laptop is.
type RouterDetector func() (addr netip.Addr, from string)

var routerDetector atomic.Pointer[RouterDetector]

// SetRouterDetector installs the detector used for an empty router_lan_ip.
// main sets it for the router scope and clears it (nil) for a laptop.
// Without one, the fallback address is used.
func SetRouterDetector(d RouterDetector) {
	if d == nil {
		routerDetector.Store(nil)
		return
	}
	routerDetector.Store(&d)
}

// Default returns a config with every default applied and nothing
// site-specific set.
func Default() *Config {
	c := &Config{}
	_ = c.finish()
	return c
}

// Load reads path, applies defaults and validates. A missing file is not an
// error: defaults are returned and found is false, so checks that need
// site-specific values skip with a reason. warnings lists non-fatal issues
// (e.g. the file is readable by other users, or Notes).
func Load(path string) (cfg *Config, found bool, warnings []string, err error) {
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		cfg = &Config{}
		return cfg, false, nil, cfg.finish()
	case err != nil:
		return nil, false, nil, fmt.Errorf("read config: %w", err)
	}

	if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, fmt.Sprintf("%s is readable by other users (mode %v); run: chmod 600 %s",
			path, info.Mode().Perm(), path))
	}

	cfg, err = Parse(raw)
	if err != nil {
		var pe *ParseError
		if errors.As(err, &pe) {
			return nil, true, warnings, fmt.Errorf("parse %s: %w", path, pe.Err)
		}
		return cfg, true, warnings, err
	}
	return cfg, true, append(warnings, cfg.Notes()...), nil
}

// Errors splits an error from Load or Parse into one line per problem,
// for a report or the page.
func Errors(err error) []string {
	if err == nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(err.Error(), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// ParseError means the JSON itself is malformed or has an unknown key.
type ParseError struct{ Err error }

func (e *ParseError) Error() string { return "parse: " + e.Err.Error() }
func (e *ParseError) Unwrap() error { return e.Err }

// Parse decodes and validates a config, exactly as Load does for a file.
// The Settings page saves through it, so the page can never write a config
// that the service would refuse to start with.
func Parse(raw []byte) (*Config, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}") // an empty file is an empty config
	}
	cfg := &Config{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // a misspelled key must not silently fall back to a default
	if err := dec.Decode(cfg); err != nil {
		return nil, &ParseError{err}
	}
	if dec.More() {
		return nil, &ParseError{errors.New("trailing data after the config object")}
	}
	return cfg, cfg.finish()
}

// finish applies defaults, then parses and validates every field, returning
// all problems at once.
func (c *Config) finish() error {
	resolversGiven := c.DNS.ResolverCIDRs != nil
	c.applyDefaults()

	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	var err error
	if c.Profile, err = ParseProfile(c.ExpectedEgress); err != nil {
		fail("expected_egress: %w", err)
	}
	// A setting that was refused approves nothing: only what passed goes
	// into Exits below.
	homeOK, homeV6OK := false, false
	if c.HomeIP != "" {
		if c.HomeAddr, err = netip.ParseAddr(c.HomeIP); err != nil || !c.HomeAddr.Is4() || !IsPublic(c.HomeAddr) {
			fail("home_ip %q: must be a public IPv4 address", c.HomeIP)
		} else {
			homeOK = true
		}
	}
	if c.HomeIPv6Prefix != "" {
		if c.HomeV6, err = netip.ParsePrefix(c.HomeIPv6Prefix); err != nil || !c.HomeV6.Addr().Is6() {
			fail("home_ipv6_prefix %q: must be an IPv6 prefix like 2001:db8:1::/48", c.HomeIPv6Prefix)
		} else {
			homeV6OK = true
		}
	}
	for _, s := range c.ExitIPs {
		p, err := ParseExit(s)
		if err != nil {
			fail("exit_ips %q: %w", s, err)
			continue
		}
		c.Exits = append(c.Exits, p)
	}
	if homeOK {
		c.Exits = append(c.Exits, netip.PrefixFrom(c.HomeAddr, 32))
	}
	if homeV6OK && !c.homeV6TooWide() {
		c.Exits = append(c.Exits, c.HomeV6.Masked())
	}
	if c.RouterLANIP == "" {
		c.detectRouter()
	} else if c.RouterAddr, err = netip.ParseAddr(c.RouterLANIP); err != nil || !c.RouterAddr.Is4() || !c.RouterAddr.IsPrivate() {
		fail("router_lan_ip %q: must be a private IPv4 address", c.RouterLANIP)
	} else {
		c.RouterFrom = "config"
	}
	if c.RouterMAC != "" && !validMAC(c.RouterMAC) {
		fail("router_mac %q: must look like aa:bb:cc:dd:ee:ff", c.RouterMAC)
	}

	for _, r := range c.TailnetRoutes {
		p, err := netip.ParsePrefix(r)
		switch {
		case err != nil || p != p.Masked():
			fail("tailnet_routes %q: must be a network like 192.168.50.0/24", r)
		case !p.Addr().IsPrivate():
			fail("tailnet_routes %q: must be a private (RFC 1918 or ULA) range", r)
		case c.RouterAddr.IsValid() && p.Contains(c.RouterAddr):
			fail("tailnet_routes %q: overlaps the router's LAN (router_lan_ip); traffic would never reach the tailnet", r)
		default:
			c.RoutedNets = append(c.RoutedNets, p)
		}
	}

	// Without nas.plex_machine_id the NAS is not an error: plex-identity
	// reads the ID (and offers it in Settings), and every other probe that
	// needs proof of home skips until it is set.
	if c.NAS.Host != "" {
		if c.NAS.Addr, err = c.ourAddr(c.NAS.Host); err != nil {
			fail("nas.host: %w", err)
		}
	}
	if c.ExitNode.Host != "" {
		if c.ExitNode.Addr, err = tailnetAddr(c.ExitNode.Host); err != nil {
			fail("exit_node.host: %w", err)
		}
	}
	if c.NAS.PlexPort < 1 || c.NAS.PlexPort > 65535 {
		fail("nas.plex_port %d: out of range", c.NAS.PlexPort)
	}
	for _, p := range append(append([]int{}, c.NAS.BlockedPorts...), c.ExitNode.BlockedPorts...) {
		if p < 1 || p > 65535 {
			fail("blocked port %d: out of range", p)
		}
	}
	for _, t := range c.ACL.Blocked {
		ap, err := netip.ParseAddrPort(t)
		if err != nil {
			fail("acl.blocked %q: must be ip:port (IPv6 as [addr]:port)", t)
			continue
		}
		if route, routed := c.SubnetRoute(ap.Addr()); routed {
			nasRoute, nasRouted := c.SubnetRoute(c.NAS.Addr)
			if !nasRouted || nasRoute != route {
				fail("acl.blocked %q: subnet-routed targets must share a tailnet_route with nas.host, "+
					"whose identity proves that route reaches home", t)
				continue
			}
		} else if !IsTailnet(ap.Addr()) && ap.Addr() != c.RouterAddr {
			fail("acl.blocked %q: only tailnet addresses, tailnet_routes or router_lan_ip may be probed", t)
			continue
		}
		c.ACLBlocked = append(c.ACLBlocked, ap)
	}

	for _, s := range c.DNS.ResolverCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			fail("dns.resolver_cidrs %q: %w", s, err)
			continue
		}
		c.ResolverNet = append(c.ResolverNet, p)
		if resolversGiven {
			c.ApprovedResolvers = append(c.ApprovedResolvers, p)
		}
	}
	for _, o := range append(append([]Observer{}, c.Egress.ObserversV4...), c.Egress.ObserversV6...) {
		if !strings.HasPrefix(o.URL, "https://") || o.Operator == "" || (o.Format != "text" && o.Format != "trace") {
			fail("egress observer %q: needs an https url, an operator and format text|trace", o.URL)
		}
	}
	c.checkServices(fail)
	if !strings.HasPrefix(c.Speed.URL, "https://") {
		fail("speed.url %q: must be https", c.Speed.URL)
	}
	if c.Speed.Min1080pMbps <= 0 || c.Speed.Min4KMbps < c.Speed.Min1080pMbps {
		fail("speed thresholds: need 0 < min_1080p_mbps <= min_4k_mbps")
	}
	return errors.Join(errs...)
}

// applyDefaults fills every unset field. nil slices get defaults; an explicit
// empty list in the file ([]) is respected as "none".
func (c *Config) applyDefaults() {
	setStr := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	setStr(&c.DNS.ControlDomain, defaultControlDomain)
	setStr(&c.Speed.URL, defaultSpeedURL)
	if c.NAS.PlexPort == 0 {
		c.NAS.PlexPort = defaultPlexPort
	}
	if c.NAS.BlockedPorts == nil {
		c.NAS.BlockedPorts = defaultNASBlocked
	}
	if c.ExitNode.BlockedPorts == nil {
		c.ExitNode.BlockedPorts = defaultExitBlocked
	}
	if c.DNS.AdDomains == nil {
		c.DNS.AdDomains = defaultAdDomains
	}
	if c.DNS.ResolverCIDRs == nil {
		c.DNS.ResolverCIDRs = defaultResolverCIDRs
	}
	if c.DNS.ResolverPTRSuffixes == nil {
		c.DNS.ResolverPTRSuffixes = defaultPTRSuffixes
	}
	if c.Egress.ObserversV4 == nil {
		c.Egress.ObserversV4 = defaultObserversV4
	}
	if c.Egress.ObserversV6 == nil {
		c.Egress.ObserversV6 = defaultObserversV6
	}
	if c.Speed.Min4KMbps == 0 {
		c.Speed.Min4KMbps = defaultMin4KMbps
	}
	if c.Speed.Min1080pMbps == 0 {
		c.Speed.Min1080pMbps = defaultMin1080pMbps
	}
}

// detectRouter fills RouterAddr for an empty router_lan_ip: from the
// detector (router only) when it finds a private IPv4 address, else the
// GL.iNet factory address.
func (c *Config) detectRouter() {
	if d := routerDetector.Load(); d != nil {
		if a, from := (*d)(); a.Is4() && a.IsPrivate() {
			c.RouterAddr, c.RouterFrom = a, from
			return
		}
	}
	c.RouterAddr = netip.MustParseAddr(FallbackRouterLANIP)
	c.RouterFrom = FallbackRouterFrom
}

// checkServices validates services; see Service for the rules.
func (c *Config) checkServices(fail func(string, ...any)) {
	if len(c.Services) > MaxServices {
		fail("services: at most %d", MaxServices)
	}
	names := map[string]bool{}
	reachable := map[netip.Addr]map[int]bool{} // host -> ports of tcp/http services
	for i := range c.Services {
		s := &c.Services[i]
		where := fmt.Sprintf("services[%d]", i)
		if s.Name != "" {
			where = fmt.Sprintf("services %q", s.Name)
		}
		if !validServiceName(s.Name) {
			fail("%s: name must be 1 to %d lowercase letters, digits or dashes, starting with a letter or digit", where, maxServiceName)
		} else if names[s.Name] {
			fail("%s: name used twice", where)
		}
		names[s.Name] = true

		a, err := c.probeAddr(s.Host)
		if err != nil {
			fail("%s: host %w", where, err)
		}
		s.Addr = a

		usesPort := s.Probe == ProbeTCP || s.Probe == ProbeHTTP || s.Probe == ProbeBlocked
		switch s.Probe {
		case ProbePing, ProbeTCP, ProbeHTTP, ProbeBlocked:
		default:
			fail("%s: probe %q: must be ping, tcp, http or blocked", where, s.Probe)
			continue
		}
		if usesPort && (s.Port < 1 || s.Port > 65535) {
			fail("%s: port %d: must be 1 to 65535", where, s.Port)
		}
		if !usesPort && s.Port != 0 {
			fail("%s: port is not used by a ping probe; remove it", where)
		}
		if s.Probe == ProbeHTTP {
			if s.Path == "" {
				s.Path = "/"
			}
			if s.Status == 0 {
				s.Status = 200
			}
			if !strings.HasPrefix(s.Path, "/") || strings.ContainsAny(s.Path, " \t\r\n#") {
				fail("%s: path %q: must start with / and contain no spaces", where, s.Path)
			}
			if s.Status < 100 || s.Status > 599 {
				fail("%s: status %d: must be an HTTP status, 100 to 599", where, s.Status)
			}
			if len(s.Contains) > maxContains {
				fail("%s: contains: at most %d characters", where, maxContains)
			}
		} else if s.Path != "" || s.Status != 0 || s.Contains != "" || s.HTTPS {
			fail("%s: path, status, contains and https only apply to http probes; remove them", where)
		}
		if (s.Probe == ProbeTCP || s.Probe == ProbeHTTP) && a.IsValid() {
			if reachable[a] == nil {
				reachable[a] = map[int]bool{}
			}
			reachable[a][s.Port] = true
		}
	}
	// Second pass: blocked probes need a reachable service on the same host.
	for _, s := range c.Services {
		if s.Probe != ProbeBlocked || !s.Addr.IsValid() {
			continue
		}
		switch ports := reachable[s.Addr]; {
		case len(ports) == 0:
			fail("services %q: a blocked probe needs a tcp or http service on %s as its positive control; "+
				"a timeout alone cannot tell a blocked port from a host that is down", s.Name, s.Host)
		case ports[s.Port]:
			fail("services %q: port %d is also listed as reachable on %s; it cannot be both", s.Name, s.Port, s.Host)
		}
	}
	if len(c.Services) > 0 && c.NAS.Host == "" {
		if _, ok := c.pinnedService(func(netip.Addr) bool { return true }); !ok {
			fail("services: with no nas.host, one http service on a tailnet address needs a \"contains\" text that " +
				"only your server returns; it proves the path reaches your network before anything else is probed")
		}
	}
}

// ServiceAnchor is the http service whose pinned text proves the path
// reaches home when there is no Plex server to do it: the first http
// service with contains set whose address can only be reached through the
// tailnet (provesHome). A service on the router never qualifies: the
// router answers whether or not the tunnel is up.
func (c *Config) ServiceAnchor() (Service, bool) {
	return c.pinnedService(c.provesHome)
}

// RouterAnchor is the first http service with contains set when no service
// qualifies as ServiceAnchor: one the user meant as the proof of home that
// sits on the router (or anywhere else that cannot prove home). ok is
// false when there is a real anchor or no pinned service at all.
func (c *Config) RouterAnchor() (Service, bool) {
	if _, ok := c.ServiceAnchor(); ok {
		return Service{}, false
	}
	return c.pinnedService(func(netip.Addr) bool { return true })
}

func (c *Config) pinnedService(where func(netip.Addr) bool) (Service, bool) {
	for _, s := range c.Services {
		if s.Probe == ProbeHTTP && s.Contains != "" && s.Addr.IsValid() && where(s.Addr) {
			return s, true
		}
	}
	return Service{}, false
}

// provesHome reports whether an answer from a can only have come through
// the tailnet: a tailnet address, or an address inside the tailnet route
// that nas.host is in (the rule probeAddr applies to routed targets).
// Never router_lan_ip. The router's own tailnet address is known only at
// run time, so the run refuses an anchor there (agent.homeProof).
func (c *Config) provesHome(a netip.Addr) bool {
	switch {
	case !a.IsValid() || a == c.RouterAddr:
		return false
	case IsTailnet(a):
		return true
	}
	route, routed := c.SubnetRoute(a)
	nasRoute, nasRouted := c.SubnetRoute(c.NAS.Addr)
	return routed && nasRouted && route == nasRoute
}

// Notes lists non-fatal problems of a config that loaded: settings that
// are accepted but cannot do what they look like they do.
func (c *Config) Notes() []string {
	var out []string
	if c.homeV6TooWide() {
		out = append(out, fmt.Sprintf("home_ipv6_prefix is wider than /%d, which is too wide to approve as an exit on a computer "+
			"of its own: an IPv6 exit is not held against it there", minExitBitsV6))
	}
	if ExampleAddr(c.HomeAddr) {
		out = append(out, "home_ip looks like an example address (a documentation range): set your home's real "+
			"public IP, or egress will never match it")
	}
	if s, ok := c.RouterAnchor(); ok && c.NAS.Host == "" {
		out = append(out, c.AnchorNote(s))
	}
	return out
}

// AnchorNote explains why service s cannot prove the path reaches home.
func (c *Config) AnchorNote(s Service) string {
	where := s.Host + " is not a tailnet address"
	if s.Addr == c.RouterAddr {
		where = "it is on the router, which answers whether or not the path reaches home"
	}
	return fmt.Sprintf("services %q: its pinned text cannot prove the path reaches home, because %s; "+
		"tailnet probes skip until nas.host is set or an http service on a tailnet address has \"contains\"",
		s.Name, where)
}

func validServiceName(n string) bool {
	if n == "" || len(n) > maxServiceName || n[0] == '-' {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// probeAddr accepts what a service or ACL target may point at: a tailnet
// address, the router's LAN address, or an address inside a tailnet route
// that nas.host shares (the NAS identity proves that route reaches home).
func (c *Config) probeAddr(host string) (netip.Addr, error) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q: must be an IP literal (hostnames are not accepted: a DNS answer on a foreign network could be spoofed)", host)
	}
	if IsTailnet(a) || a == c.RouterAddr {
		return a, nil
	}
	if route, routed := c.SubnetRoute(a); routed {
		if nasRoute, ok := c.SubnetRoute(c.NAS.Addr); ok && nasRoute == route {
			return a, nil
		}
		return netip.Addr{}, fmt.Errorf("%q: inside tailnet route %s, but nas.host is not, so nothing proves that route reaches home", host, route)
	}
	return netip.Addr{}, fmt.Errorf("%q: not a tailnet address (100.64.0.0/10), not router_lan_ip and not inside tailnet_routes; refusing to probe it", host)
}

// SubnetRoute returns the configured tailnet route containing a, if any.
// Tailscale's own ranges are never subnet routes.
func (c *Config) SubnetRoute(a netip.Addr) (netip.Prefix, bool) {
	if !a.IsValid() || IsTailnet(a) {
		return netip.Prefix{}, false
	}
	for _, p := range c.RoutedNets {
		if p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// ourAddr parses host as an IP literal that is a tailnet address or inside a
// configured tailnet route.
func (c *Config) ourAddr(host string) (netip.Addr, error) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q: must be an IP literal (hostnames are not accepted)", host)
	}
	if _, routed := c.SubnetRoute(a); routed || IsTailnet(a) {
		return a, nil
	}
	return netip.Addr{}, fmt.Errorf("%q: not a tailnet address and not inside tailnet_routes; refusing to probe it", host)
}

// tailnetAddr parses host as an IP literal inside a Tailscale range.
func tailnetAddr(host string) (netip.Addr, error) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q: must be a tailnet IP literal (hostnames are not accepted)", host)
	}
	if !IsTailnet(a) {
		return netip.Addr{}, fmt.Errorf("%q: not a tailnet address (100.64.0.0/10 or fd7a:115c:a1e0::/48); refusing to probe it", host)
	}
	return a, nil
}

// notPublic are ranges that pass IsGlobalUnicast but are never routed on
// the internet: "this network", IETF protocol assignments, TEST-NET-1, 6to4
// relay anycast, the benchmarking range, class E, IPv6's discard-only block
// and its newer documentation block. An observer answering from one of them
// is broken or spoofed, and must not join the egress quorum. TEST-NET-2 and
// TEST-NET-3 (198.51.100.0/24, 203.0.113.0/24) and 2001:db8::/32 stay public
// on purpose: this project uses them as the stand-ins for real public
// addresses in tests, docs and the demo (see ExampleAddr).
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("3fff::/20"),
}

// exampleRanges are the documentation ranges IsPublic accepts on purpose.
var exampleRanges = []netip.Prefix{
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// ExampleAddr reports whether a is in a documentation range that IsPublic
// still accepts (see notPublic): fine in a test, a mistake in a real config.
func ExampleAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range exampleRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsPublic reports whether a is a globally routable unicast address: not
// loopback, link-local, RFC 1918, ULA, the tailnet/CGNAT range or one of
// the reserved ranges in notPublic. Checks use it to reject nonsense
// answers from public observers.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap() // ::ffff:100.64.0.1 is CGNAT, not public
	if !a.IsGlobalUnicast() || a.IsPrivate() || IsTailnet(a) {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func validMAC(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 || strings.Trim(strings.ToLower(p), "0123456789abcdef") != "" {
			return false
		}
	}
	return true
}
