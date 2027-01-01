package agent

// Wiring every check to its real dependencies. This is the only place
// production clients and platform functions are injected; tests inject
// fakes instead.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// Per-request timeouts for the wired clients.
const (
	observerTimeout = 5 * time.Second
	// PlexTimeout bounds one Plex /identity request.
	PlexTimeout    = 3 * time.Second
	portalTimeout  = 4 * time.Second
	portalDeadline = 5 * time.Second
	// leakWindow is how long lan-leak watches the connection table.
	leakWindow = 3 * time.Second
	// dnsLoadTimeout is how long dns-reliability waits for each reply: the
	// same budget the other DNS checks give a lookup.
	dnsLoadTimeout = 2 * time.Second
	// dnsLoadDelay lets the other DNS checks finish before the burst, so a
	// rate limit it trips does not make them inconclusive too.
	dnsLoadDelay = 2 * time.Second
	// serviceTimeout bounds one service probe.
	serviceTimeout = 5 * time.Second
	// maxPeerTargets bounds the ACL probes of other tailnet devices per run.
	maxPeerTargets = 12
)

// adguardConfig is where AdGuard Home keeps its settings on GL firmware.
const adguardConfig = "/etc/AdGuardHome/config.yaml"

// uplinkResolvConf lists the DNS servers the uplink's DHCP handed out.
const uplinkResolvConf = "/tmp/resolv.conf.d/resolv.conf.auto"

// wiring is what one set of checks is built from.
type wiring struct {
	cfg       *config.Config
	expect    checks.ExpectedProfile
	net       checks.Network
	ts        platform.TailscaleState // this run's one tailscaled snapshot
	wg        []platform.WGDevice     // and its one read of the WireGuard interfaces
	wgErr     error                   // with the reason when that read failed
	leakWatch *checks.LeakWatch
	carried   *checks.FlowSet
}

// checks builds the list in report order. Under the none profile the
// tunnel checks skip with "no tunnel configured".
func (w wiring) checks() []checks.Check {
	cfg, network := w.cfg, w.net
	var system checks.Resolver = net.DefaultResolver

	// DNS checks ask the system resolver and, when we are on the router's
	// LAN, the router directly, so a failure can be attributed.
	dnsResolvers := []checks.NamedResolver{{Name: "system", Resolver: system}}
	routerDNS := checks.NewDirectResolver(netip.AddrPortFrom(cfg.RouterAddr, 53))
	routerName := "router " + cfg.RouterAddr.String()
	skippedRouter := ""
	switch {
	case network.OnRouter:
		// The router's own resolv.conf points at the WAN's DNS, not AdGuard
		// (seen live: the carrier's resolver answered). Ask what LAN clients
		// ask: dnsmasq on the LAN address, which forwards to AdGuard.
		system = routerDNS
		dnsResolvers = []checks.NamedResolver{{Name: routerName, Resolver: system}}
	case network.OnRouterLAN():
		dnsResolvers = append(dnsResolvers, checks.NamedResolver{Name: routerName, Resolver: routerDNS})
	default:
		skippedRouter = "direct query to the router skipped: not on its LAN"
	}

	// Private Relay is a property of the network's resolver: ask the router
	// directly when we can, so the answer is not skewed by this device's
	// own relay settings.
	relayResolver := dnsResolvers[len(dnsResolvers)-1]

	// One proof per run that the path reaches home, shared by nas-ping,
	// acl-blocked and the services: Plex's identity when there is a NAS,
	// otherwise the anchor http service and its pinned text. control is
	// the port on that gear that must connect.
	proof, _ := nasProof(cfg)
	home, control, anchor := homeProof(cfg, network, proof)

	// Through a WireGuard tunnel the egress probes are bound to its
	// interface: GL keeps the router's own traffic out of its VPN client,
	// so an unbound probe would measure the uplink, and a bound one cannot
	// leave any other way.
	expect := w.expect
	bind := w.tunnelControl()
	client := func(network string) *http.Client {
		if bind != nil {
			return checks.NewHTTPClientVia(network, observerTimeout, bind)
		}
		return checks.NewHTTPClient(network, observerTimeout)
	}
	// One round of IPv4 observer requests per run, shared by egress-ipv4
	// (addresses) and clock (Date headers).
	observers := &checks.ObserverRound{Client: client("tcp4"), Observers: cfg.Egress.ObserversV4}
	exitAt := w.exitEndpoint()
	// The leak checks and the kill switch are IPv4 only: with an IPv6 route
	// to the internet they warn instead of passing.
	v6Route := func() bool {
		_, err := platform.SourceAddr(netip.MustParseAddr("2606:4700:4700::1111"))
		return err == nil
	}

	list := append([]checks.Check{
		checks.Clock{Round: observers},
		checks.OnRouterCheck{
			Net:         network,
			RouterMAC:   cfg.RouterMAC,
			NeighborMAC: platform.NeighborMAC,
			Nudge:       platform.NudgeNeighbor,
		},
		checks.ClientTunnel{Net: network, NAS: cfg.NAS.Addr},
		checks.EgressV4{Round: observers, Expect: expect, Home: cfg.HomeAddr, ExitEndpoint: exitAt},
		checks.EgressUDP{
			Servers:      checks.DefaultSTUNServers,
			Timeout:      observerTimeout,
			Expect:       expect,
			Home:         cfg.HomeAddr,
			ExitEndpoint: exitAt,
			Control:      bind,
		},
		checks.EgressV6{
			Client:      client("tcp6"),
			Observers:   cfg.Egress.ObserversV6,
			Expect:      expect,
			InterfaceOf: func(a netip.Addr) string { return platform.InterfaceOf(a, network.Locals) },
			HomePrefix:  cfg.HomeV6,
			SourceAddr:  platform.SourceAddr,
		},
		checks.FailClosed{Expect: expect, Net: network, ReadPolicy: platform.ReadPolicy, KillSwitch: cfg.KillSwitch, V6Route: v6Route},
		checks.LanLeak{Expect: expect, Net: network, Window: leakWindow, ReadConntrack: platform.ReadConntrack, Carried: w.carried, V6Route: v6Route},
		checks.LeakWatchCheck{Watch: w.leakWatch, V6Route: v6Route},
		checks.WireGuard{Expect: expect, Read: func() ([]platform.WGDevice, error) { return w.wg, w.wgErr }},
		checks.DNSPath{
			Router:         cfg.RouterAddr,
			ReadResolvConf: func() (io.ReadCloser, error) { return os.Open("/etc/resolv.conf") },
		},
		w.resolverIdentity(system),
		checks.Sinkhole{
			Resolvers:     dnsResolvers,
			AdDomains:     cfg.DNS.AdDomains,
			ControlDomain: cfg.DNS.ControlDomain,
			Skipped:       skippedRouter,
		},
		checks.PrivateRelay{Resolver: relayResolver, Control: cfg.DNS.ControlDomain},
		checks.DNSReliability{
			Net:            network,
			Exchange:       checks.UDPExchange(netip.AddrPortFrom(cfg.RouterAddr, 53), dnsLoadTimeout),
			BurstNames:     checks.DefaultBurstNames,
			Upstream:       12,
			UpstreamGap:    100 * time.Millisecond,
			UpstreamSuffix: "example.com",
			Delay:          dnsLoadDelay,
		},
		checks.AdGuardConfig{ReadConfig: func() (io.ReadCloser, error) { return os.Open(adguardConfig) }},
		checks.PlexDirect{Resolvers: dnsResolvers, NAS: cfg.NAS.Addr},
		checks.NASPing{Net: network, Proof: proof, NAS: cfg.NAS.Addr, PlexPort: cfg.NAS.PlexPort, Ping: platform.Ping},
		checks.PlexIdentity{Net: network, Proof: proof},
		checks.ACLBlocked{
			Net:          network,
			Proof:        home,
			Dialer:       &net.Dialer{},
			Control:      control,
			Targets:      withoutServices(cfg, append(aclTargets(cfg), w.peerTargets()...)),
			Offline:      w.offlinePeers(),
			HostControls: hostControls(cfg),
			NoControl:    noControl(cfg, network),
		},
		checks.TailscaleKey{State: w.tailscale},
		checks.TailnetRoutes{
			Net:   network,
			State: w.tailscale,
			Prefs: func(ctx context.Context) (platform.TailscalePrefs, error) {
				return platform.ReadTailscalePrefs(ctx, platform.TailscaleSocket)
			},
		},
		checks.WANExposure{
			Net:           network,
			ReadFirewall:  func() ([]platform.UCISection, error) { return platform.ReadUCI("firewall") },
			ReadListeners: platform.ReadListeners,
		},
		checks.WANIdentity{
			Net: network,
			InterfaceMAC: func(name string) (net.HardwareAddr, error) {
				ifc, err := net.InterfaceByName(name)
				if err != nil {
					return nil, err
				}
				return ifc.HardwareAddr, nil
			},
			ReadNetwork: func() ([]platform.UCISection, error) { return platform.ReadUCI("network") },
			Hostname:    os.Hostname,
			GL:          platform.GLFirmware() != "",
		},
		checks.RemoteAccess{ReadUCI: platform.ReadUCI, Processes: platform.ProcessNames},
		checks.WiFiSecurity{ReadWireless: func() ([]platform.UCISection, error) { return platform.ReadUCI("wireless") }},
		checks.Firmware{Model: platform.RouterModel(), Version: platform.GLFirmware()},
	}, serviceChecks(cfg, network, home, anchor)...)
	if expect.Profile == config.ProfileNone {
		checks.SkipTunnelChecks(list, expect.Tunnel)
	}
	if expect.Tunnel.Kind != checks.TunnelWireGuard {
		// Its row is only worth showing for a WireGuard tunnel.
		list = slices.DeleteFunc(list, func(c checks.Check) bool { return c.Info().ID == "wireguard" })
	} else if !w.ts.Running() {
		checks.SkipTailscaleChecks(list)
	}
	return list
}

// tunnelControl binds a probe socket to the WireGuard tunnel's interface,
// or is nil when the probes take the default path (see
// checks.ExpectedProfile.ViaWireGuard). With the client on and no
// interface to bind to, the probes fail rather than measure another path.
func (w wiring) tunnelControl() func(network, address string, c syscall.RawConn) error {
	if !w.net.OnRouter || !w.expect.ViaWireGuard() {
		return nil
	}
	if w.expect.Tunnel.Interface == "" {
		return func(string, string, syscall.RawConn) error {
			return errors.New("the WireGuard client has no interface")
		}
	}
	return platform.BindControl(w.expect.Tunnel.Interface)
}

// tailscale returns the run's snapshot, for the checks that read it.
func (w wiring) tailscale(context.Context) platform.TailscaleState { return w.ts }

// nasProof is the shared NAS identity proof and its control address (the
// Plex port), zero when no NAS is configured.
func nasProof(cfg *config.Config) (*checks.NASProof, netip.AddrPort) {
	var control netip.AddrPort
	if cfg.NAS.Addr.IsValid() {
		control = netip.AddrPortFrom(cfg.NAS.Addr, uint16(cfg.NAS.PlexPort))
	}
	return &checks.NASProof{
		Client:    checks.NewHTTPClient("tcp", PlexTimeout),
		NAS:       control,
		MachineID: cfg.NAS.PlexMachineID,
	}, control
}

// serviceSource is where service probes leave from. On the router, from
// its LAN address: that is how a phone's request arrives at the service,
// and a tailnet host that cannot route replies back to the LAN answers the
// router but not the phone.
func serviceSource(cfg *config.Config, network checks.Network) (source netip.Addr, client *http.Client, dialer checks.Dialer) {
	client = checks.NewHTTPClient("tcp", serviceTimeout)
	dialer = &net.Dialer{}
	if network.OnRouter && cfg.RouterAddr.IsValid() {
		source = cfg.RouterAddr
		client = checks.NewHTTPClientFrom("tcp", serviceTimeout, source)
		dialer = &net.Dialer{LocalAddr: &net.TCPAddr{IP: source.AsSlice()}}
	}
	return source, client, dialer
}

// homeProof picks what proves the path reaches home this run: the NAS
// (Plex's identity) when there is one, otherwise the anchor service
// (config.ServiceAnchor, never one on the router), which is itself the one
// probe allowed first. control is the port on that gear that must connect,
// the positive control for acl-blocked; zero when nothing can prove home.
func homeProof(cfg *config.Config, network checks.Network, nas *checks.NASProof) (proof checks.Prover, control netip.AddrPort, anchor *checks.ServiceProof) {
	if cfg.NAS.Addr.IsValid() {
		return nas, nas.NAS, nil
	}
	spec, ok := cfg.ServiceAnchor()
	if !ok {
		if s, onRouter := cfg.RouterAnchor(); onRouter {
			return unproven(cfg.AnchorNote(s)), netip.AddrPort{}, nil
		}
		return nas, netip.AddrPort{}, nil
	}
	if note := ownAnchor(spec, network); note != "" {
		return unproven(note), netip.AddrPort{}, nil
	}
	_, client, _ := serviceSource(cfg, network)
	anchor = &checks.ServiceProof{Client: client, Spec: spec}
	return anchor, netip.AddrPortFrom(spec.Addr, uint16(spec.Port)), anchor
}

// ownAnchor is why an anchor on one of this device's own addresses (the
// router's tailnet address, say) cannot prove home: it answers whether or
// not the path gets there. The config cannot know these addresses, so the
// run checks them. Empty when the anchor is elsewhere.
func ownAnchor(s config.Service, network checks.Network) string {
	if !slices.Contains(checks.OwnAddrs(network), s.Addr) {
		return ""
	}
	return fmt.Sprintf("services %q: its pinned text cannot prove the path reaches home, because %s is this device's own address; "+
		"tailnet probes skip until nas.host is set or an http service on another tailnet device has \"contains\"", s.Name, s.Host)
}

// unproven is the proof when the only candidate cannot prove home (see
// config.Config.AnchorNote): every probe that needs it skips with why.
type unproven string

func (u unproven) Verify(context.Context) error { return errors.New(string(u)) }

// serviceChecks builds one check per configured service, all sharing the
// run's proof of home (homeProof).
func serviceChecks(cfg *config.Config, network checks.Network, proof checks.Prover, anchor *checks.ServiceProof) []checks.Check {
	if len(cfg.Services) == 0 {
		return nil
	}
	source, client, dialer := serviceSource(cfg, network)
	// A reachable tcp/http port per host: the positive control for blocked
	// probes and the TCP fallback for ping.
	control := firstPerHost(nil, openServices(cfg))
	var out []checks.Check
	for _, s := range cfg.Services {
		c := checks.Service{
			Net: network, Proof: proof, Spec: s, Client: client, Dialer: dialer,
			Control: control[s.Addr], Ping: platform.Ping, Source: source,
		}
		if source.IsValid() {
			c.RouterClient, c.RouterDialer = checks.NewHTTPClient("tcp", serviceTimeout), &net.Dialer{}
		}
		if anchor != nil && s.Name == anchor.Spec.Name {
			c.Anchor = anchor
		}
		out = append(out, c)
	}
	return out
}

// noControl is acl-blocked's skip reason when the config's only candidate
// for a positive control cannot prove home; empty otherwise.
func noControl(cfg *config.Config, network checks.Network) string {
	if cfg.NAS.Addr.IsValid() {
		return ""
	}
	if s, ok := cfg.ServiceAnchor(); ok {
		return ownAnchor(s, network)
	}
	if s, ok := cfg.RouterAnchor(); ok {
		return cfg.AnchorNote(s)
	}
	return ""
}

// openServices lists, in config order, the address and port of every tcp
// or http service: ports the user expects to be open.
func openServices(cfg *config.Config) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range cfg.Services {
		if (s.Probe == config.ProbeTCP || s.Probe == config.ProbeHTTP) && s.Port != 0 {
			out = append(out, netip.AddrPortFrom(s.Addr, uint16(s.Port)))
		}
	}
	return out
}

// firstPerHost adds to m (created when nil) the first port of each host
// that m does not have yet.
func firstPerHost(m map[netip.Addr]netip.AddrPort, ports []netip.AddrPort) map[netip.Addr]netip.AddrPort {
	if m == nil {
		m = map[netip.Addr]netip.AddrPort{}
	}
	for _, p := range ports {
		if _, ok := m[p.Addr()]; !ok {
			m[p.Addr()] = p
		}
	}
	return m
}

// hostControls maps each host with a configured tcp or http service (and
// the NAS, by its Plex port) to a port known to be open, proving the host
// is up.
func hostControls(cfg *config.Config) map[netip.Addr]netip.AddrPort {
	var nas []netip.AddrPort
	if cfg.NAS.Addr.IsValid() && cfg.NAS.PlexPort != 0 {
		nas = append(nas, netip.AddrPortFrom(cfg.NAS.Addr, uint16(cfg.NAS.PlexPort)))
	}
	return firstPerHost(firstPerHost(nil, nas), openServices(cfg))
}

// withoutServices drops ACL targets that a tcp or http service expects to
// be open: the user's explicit service wins over a default "must be
// blocked" port (NAS SSH, every peer's SSH), instead of a false fail.
func withoutServices(cfg *config.Config, targets []netip.AddrPort) []netip.AddrPort {
	open := map[netip.AddrPort]bool{}
	for _, p := range openServices(cfg) {
		open[p] = true
	}
	var out []netip.AddrPort
	for _, t := range targets {
		if !open[t] {
			out = append(out, t)
		}
	}
	return out
}

// aclTargets lists every address:port the ACL must block: known services on
// the NAS and exit node, plus any extra targets from config.
func aclTargets(cfg *config.Config) []netip.AddrPort {
	var out []netip.AddrPort
	if cfg.NAS.Addr.IsValid() {
		for _, p := range cfg.NAS.BlockedPorts {
			out = append(out, netip.AddrPortFrom(cfg.NAS.Addr, uint16(p)))
		}
	}
	if cfg.ExitNode.Addr.IsValid() {
		for _, p := range cfg.ExitNode.BlockedPorts {
			out = append(out, netip.AddrPortFrom(cfg.ExitNode.Addr, uint16(p)))
		}
	}
	return append(out, cfg.ACLBlocked...)
}

// peerTargets, on the router, adds the other online devices of this
// tailnet (SSH port) to what the ACL must block: the router may reach only
// the NAS and the exit node, so a device added to the tailnet later is
// covered without a config change. Only our own gear is probed
// (platform.TailscalePeer.Ours): never a node shared in or out, a Mullvad
// exit node or a name outside this tailnet, and never another member's
// device when the router is signed in as a user. A timeout means the ACL
// dropped it; a refusal means the ACL let the packet through.
func (w wiring) peerTargets() []netip.AddrPort {
	if !w.net.OnRouter {
		return nil
	}
	var out []netip.AddrPort
	for _, p := range w.ts.Peers {
		if !p.Online || !p.Ours(w.ts.Status) || len(out) >= maxPeerTargets {
			continue
		}
		for _, a := range p.Addrs {
			if a.Is4() && config.IsTailnet(a) && a != w.cfg.NAS.Addr && a != w.cfg.ExitNode.Addr {
				out = append(out, netip.AddrPortFrom(a, 22))
				break
			}
		}
	}
	return out
}

// offlinePeers, on the router, lists the tailnet addresses of peers
// Tailscale reports offline: their targets cannot be tested.
func (w wiring) offlinePeers() func(context.Context) map[netip.Addr]bool {
	if !w.net.OnRouter {
		return nil
	}
	return func(context.Context) map[netip.Addr]bool {
		out := map[netip.Addr]bool{}
		for _, p := range w.ts.Peers {
			if !p.Online {
				for _, a := range p.Addrs {
					out[a] = true
				}
			}
		}
		return out
	}
}

// exitEndpoint, on the router, is the public address Tailscale reaches the
// current exit node at (see checks.EgressV4.ExitEndpoint), or through a
// WireGuard tunnel the address of the peer all IPv4 is encrypted to.
func (w wiring) exitEndpoint() func(context.Context) netip.Addr {
	if !w.net.OnRouter {
		return nil
	}
	if w.expect.ViaWireGuard() {
		return func(context.Context) netip.Addr {
			for _, d := range w.wg {
				if p, ok := d.FullTunnel(); ok && d.Name == w.expect.Tunnel.Interface {
					return p.Endpoint.Addr()
				}
			}
			return netip.Addr{}
		}
	}
	return func(context.Context) netip.Addr { return w.ts.ExitEndpoint() }
}

// resolverIdentity wires dns-resolver; on the router it also knows
// AdGuard's upstreams and can ask the uplink's own resolver.
func (w wiring) resolverIdentity(system checks.Resolver) checks.ResolverIdentity {
	c := checks.ResolverIdentity{Resolver: system, AllowNets: w.cfg.ResolverNet, PTRSuffixes: w.cfg.DNS.ResolverPTRSuffixes, Profile: w.expect.Profile}
	if !w.net.OnRouter {
		return c
	}
	c.Upstreams = func() []string {
		f, err := os.Open(adguardConfig)
		if err != nil {
			return nil
		}
		defer f.Close()
		return checks.AdGuardUpstreams(f)
	}
	c.Local = uplinkWhoami
	return c
}

// uplinkWhoami asks the uplink's DHCP-assigned DNS server (the hotel's)
// which resolver it uses: one query, sent out of the WAN with Tailscale's
// bypass mark, as the captive portal probe is.
func uplinkWhoami(ctx context.Context) (netip.Addr, error) {
	f, err := os.Open(uplinkResolvConf)
	if err != nil {
		return netip.Addr{}, err
	}
	servers, err := checks.ParseNameservers(f)
	f.Close()
	if err != nil || len(servers) == 0 {
		return netip.Addr{}, fmt.Errorf("no DNS server from the uplink's DHCP")
	}
	server, err := netip.ParseAddr(servers[0])
	if err != nil {
		return netip.Addr{}, err
	}
	r := checks.NewDirectResolverControl(netip.AddrPortFrom(server, 53), platform.MarkControl(platform.TailscaleBypassMark))
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := r.LookupHost(ctx, checks.WhoamiName)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("%s did not answer: %v", server, err)
	}
	return netip.ParseAddr(addrs[0])
}

// preconditions run before everything else and can hold the rest back.
// The portal probe leaves through the WAN (Tailscale's bypass mark), since
// the hotel's login page is only visible outside the tunnel. GL keeps the
// router's own traffic out of its WireGuard client, so the probe leaves
// through the WAN there too. Any other WireGuard tunnel carries it, and the
// check is told so (see checks.CaptivePortal.Tunnel).
func preconditions(scope checks.Scope, expect checks.ExpectedProfile) []checks.Check {
	portal := checks.CaptivePortal{Client: checks.NewHTTPClient("tcp4", portalTimeout), Probes: checks.DefaultPortalProbes}
	if scope == checks.ScopeRouter {
		portal.Client = checks.NewHTTPClientControl("tcp4", portalTimeout, platform.MarkControl(platform.TailscaleBypassMark))
		if t := expect.Tunnel; expect.ViaWireGuard() && !t.GL && t.Interface != "" {
			portal.Tunnel = "the WireGuard tunnel (" + t.Interface + ")"
		}
	}
	return []checks.Check{portal}
}

// speedCheck is wired separately because it runs after the other checks, so
// saturating the link cannot distort their timings. progress receives live
// phase updates for the status line.
func speedCheck(cfg *config.Config, progress func(string)) checks.Check {
	return checks.Speed{
		Client:   checks.NewSpeedClient(),
		BaseURL:  cfg.Speed.URL,
		Min4K:    cfg.Speed.Min4KMbps,
		Min1080p: cfg.Speed.Min1080pMbps,
		Progress: progress,
	}
}

// TestServices runs a draft config's service probes (and the Plex identity
// they may depend on) once, as a run would, without saving anything.
func (a *Agent) TestServices(ctx context.Context, draft *config.Config) []checks.Result {
	network := a.Network(draft)
	proof, control := nasProof(draft)
	var list []checks.Check
	if control.IsValid() {
		list = append(list, checks.PlexIdentity{Net: network, Proof: proof})
	}
	home, _, anchor := homeProof(draft, network, proof)
	list = append(list, serviceChecks(draft, network, home, anchor)...)
	return checks.RunAll(ctx, a.scope, list, nil)
}
