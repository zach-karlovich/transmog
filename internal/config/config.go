// Package config loads and validates config.local.json.
//
// Validation enforces the project's safety rule in code: every host we probe
// directly (NAS, exit node, ACL targets) must be a tailnet address, inside a
// subnet a tailnet node advertises (tailnet_routes), or the Beryl's LAN
// address, so a typo can never point a probe at the hotel or upstream
// network. Targets must be IP literals: a hostname would add a DNS lookup
// that an attacker on the path could spoof.
//
// Routing alone cannot prove a probe reaches home (a Beryl not on the tailnet
// forwards 100.x to its WAN; subnet routes are private ranges a hotel may
// reuse). Config therefore requires nas.plex_machine_id with nas.host, and
// checks prove the NAS's identity before probing anything else.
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
)

// Profile is the expected egress path.
type Profile string

const (
	// ProfileHome: the exit node (homepi) is on; public IP must be the home IP.
	ProfileHome Profile = "home"
	// ProfileDirect: the exit node is off; traffic leaves via the hotel WAN.
	ProfileDirect Profile = "direct"
	// ProfileUnset: no expectation configured; egress can only be reported.
	ProfileUnset Profile = ""
)

// ParseProfile validates a profile name from config or a flag.
func ParseProfile(s string) (Profile, error) {
	switch p := Profile(strings.ToLower(strings.TrimSpace(s))); p {
	case ProfileHome, ProfileDirect, ProfileUnset:
		return p, nil
	}
	return ProfileUnset, fmt.Errorf("unknown egress profile %q (want home or direct)", s)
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
	RouterLANIP    string `json:"router_lan_ip"`
	RouterMAC      string `json:"router_mac"`
	// TailnetRoutes are subnets a tailnet node (homepi) advertises as a subnet
	// router, exactly as shown in the Tailscale admin console.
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

	Profile     Profile          `json:"-"`
	HomeAddr    netip.Addr       `json:"-"` // zero if unset
	HomeV6      netip.Prefix     `json:"-"` // zero if unset
	RouterAddr  netip.Addr       `json:"-"`
	ACLBlocked  []netip.AddrPort `json:"-"`
	ResolverNet []netip.Prefix   `json:"-"`
	RoutedNets  []netip.Prefix   `json:"-"`
}

// NAS is the Synology running Plex, reached over the tailnet.
type NAS struct {
	Host          string `json:"host"`
	PlexPort      int    `json:"plex_port"`
	PlexMachineID string `json:"plex_machine_id"`
	// BlockedPorts are services known to listen on the NAS (SSH, SMB, DSM)
	// that the ACL must block. A real listener that times out is strong
	// proof the ACL is filtering. nil means the defaults; [] means none.
	BlockedPorts []int `json:"blocked_ports"`

	Addr netip.Addr `json:"-"`
}

// ExitNode is the home Pi (homepi). The ACL allows it as an exit node only.
type ExitNode struct {
	Host         string `json:"host"`
	BlockedPorts []int  `json:"blocked_ports"`

	Addr netip.Addr `json:"-"`
}

// ACL lists extra "ip:port" targets the Beryl must not reach.
type ACL struct {
	Blocked []string `json:"blocked"`
}

// DNS configures the DNS checks.
type DNS struct {
	AdDomains           []string `json:"ad_domains"`
	ControlDomain       string   `json:"control_domain"`
	ResolverCIDRs       []string `json:"resolver_cidrs"`
	ResolverPTRSuffixes []string `json:"resolver_ptr_suffixes"`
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
	defaultRouterLANIP = "192.168.8.1" // GL.iNet factory LAN address
	defaultPlexPort    = 32400
	defaultNASBlocked  = []int{22, 445, 5000, 5001} // SSH, SMB, DSM http/https
	defaultExitBlocked = []int{22}                  // SSH on homepi
	// Ad-serving hostnames that mainstream blocklists (AdGuard DNS filter)
	// block. Not bare googlesyndication.com: lists block its ad servers, not
	// the apex (verified 2026-09-23 against AdGuard DNS filter).
	defaultAdDomains     = []string{"doubleclick.net", "pagead2.googlesyndication.com"}
	defaultControlDomain = "example.com" // IANA-reserved, never on blocklists
	// Quad9's resolvers query authoritative servers from WoodyNet (Packet
	// Clearing House) space, often without reverse DNS. Verified 2026-09-23
	// from the Beryl: whoami.akamai.net answered 74.63.17.x (74.63.16.0/20,
	// WoodyNet). Other Quad9 sites may use other WoodyNet/PCH ranges; the
	// resolver check prints the IP so a new range can be added to config.
	defaultResolverCIDRs = []string{"74.63.16.0/20"}
	defaultPTRSuffixes   = []string{"quad9.net", "pch.net"}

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
// (e.g. the file is readable by other users).
func Load(path string) (cfg *Config, found bool, warnings []string, err error) {
	cfg = &Config{}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return cfg, false, nil, cfg.finish()
	case err != nil:
		return nil, false, nil, fmt.Errorf("read config: %w", err)
	}

	if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, fmt.Sprintf("%s is readable by other users (mode %v); run: chmod 600 %s",
			path, info.Mode().Perm(), path))
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // a misspelled key must not silently fall back to a default
	if err := dec.Decode(cfg); err != nil {
		return nil, true, warnings, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, true, warnings, cfg.finish()
}

// finish applies defaults, then parses and validates every field, returning
// all problems at once.
func (c *Config) finish() error {
	c.applyDefaults()

	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	var err error
	if c.Profile, err = ParseProfile(c.ExpectedEgress); err != nil {
		fail("expected_egress: %w", err)
	}
	if c.HomeIP != "" {
		if c.HomeAddr, err = netip.ParseAddr(c.HomeIP); err != nil || !c.HomeAddr.Is4() || !IsPublic(c.HomeAddr) {
			fail("home_ip %q: must be a public IPv4 address", c.HomeIP)
		}
	}
	if c.HomeIPv6Prefix != "" {
		if c.HomeV6, err = netip.ParsePrefix(c.HomeIPv6Prefix); err != nil || !c.HomeV6.Addr().Is6() {
			fail("home_ipv6_prefix %q: must be an IPv6 prefix like 2001:db8:1::/48", c.HomeIPv6Prefix)
		}
	}
	if c.RouterAddr, err = netip.ParseAddr(c.RouterLANIP); err != nil || !c.RouterAddr.Is4() || !c.RouterAddr.IsPrivate() {
		fail("router_lan_ip %q: must be a private IPv4 address", c.RouterLANIP)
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

	if c.NAS.Host != "" {
		if c.NAS.Addr, err = c.ourAddr(c.NAS.Host); err != nil {
			fail("nas.host: %w", err)
		} else if c.NAS.PlexMachineID == "" {
			fail("nas.plex_machine_id: required with nas.host; transmog proves it reached your NAS before " +
				"probing anything else (get it from http://<nas>:32400/identity on the home LAN)")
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
	}
	for _, o := range append(append([]Observer{}, c.Egress.ObserversV4...), c.Egress.ObserversV6...) {
		if !strings.HasPrefix(o.URL, "https://") || o.Operator == "" || (o.Format != "text" && o.Format != "trace") {
			fail("egress observer %q: needs an https url, an operator and format text|trace", o.URL)
		}
	}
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
	setStr(&c.RouterLANIP, defaultRouterLANIP)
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

// IsPublic reports whether a is a globally routable unicast address: not
// loopback, link-local, RFC 1918, ULA or the tailnet/CGNAT range. Checks use
// it to reject nonsense answers from public observers.
func IsPublic(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !IsTailnet(a)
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
