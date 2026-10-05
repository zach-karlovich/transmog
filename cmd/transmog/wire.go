package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// Per-request timeouts for the wired clients.
const (
	observerTimeout = 5 * time.Second
	plexTimeout     = 3 * time.Second
	portalTimeout   = 4 * time.Second
	portalDeadline  = 5 * time.Second
	// leakWindow is how long lan-leak watches the connection table.
	leakWindow = 3 * time.Second
	// dnsLoadTimeout is how long dns-reliability waits for each reply: the
	// same budget the other DNS checks give a lookup.
	dnsLoadTimeout = 2 * time.Second
	// dnsLoadDelay lets the other DNS checks finish before the burst, so a
	// rate limit it trips does not make them inconclusive too.
	dnsLoadDelay = 2 * time.Second
)

// snapshotNetwork reads local routing state once per run.
func snapshotNetwork(cfg *config.Config, scope checks.Scope) checks.Network {
	gw, gwErr := platform.DefaultGateway()
	locals, _ := platform.LocalAddrs() // an empty list only weakens interface names in the report
	return checks.Network{
		Gateway:    gw,
		GatewayErr: gwErr,
		RouterAddr: cfg.RouterAddr,
		OnRouter:   scope == checks.ScopeRouter,
		Locals:     locals,
		SourceAddr: platform.SourceAddr,
	}
}

// buildChecks wires every check to its real dependencies. This is the only
// place production clients and platform functions are injected; tests
// inject fakes instead. Order here is the order of the report.
func buildChecks(cfg *config.Config, expect checks.ExpectedProfile, network checks.Network) []checks.Check {
	var system checks.Resolver = net.DefaultResolver

	// DNS checks ask the system resolver and, when we are on the router's LAN,
	// the router directly, so a failure can be attributed.
	dnsResolvers := []checks.NamedResolver{{Name: "system", Resolver: system}}
	skippedRouter := ""
	switch {
	case network.OnRouter:
		// The router's own resolv.conf points at the WAN's DNS, not AdGuard
		// (seen live: the carrier's resolver answered). Ask what LAN clients
		// ask: dnsmasq on the LAN address, which forwards to AdGuard.
		system = checks.NewDirectResolver(netip.AddrPortFrom(cfg.RouterAddr, 53))
		dnsResolvers = []checks.NamedResolver{{Name: "router " + cfg.RouterAddr.String(), Resolver: system}}
	case network.OnRouterLAN():
		dnsResolvers = append(dnsResolvers, checks.NamedResolver{
			Name: "router " + cfg.RouterAddr.String(), Resolver: checks.NewDirectResolver(netip.AddrPortFrom(cfg.RouterAddr, 53))})
	default:
		skippedRouter = "direct query to the router skipped: not on its LAN"
	}

	// Private Relay is a property of the network's resolver: ask the router
	// directly when we can, so the answer is not skewed by this Mac's own
	// relay settings.
	relayResolver := dnsResolvers[len(dnsResolvers)-1]

	var control netip.AddrPort
	if cfg.NAS.Addr.IsValid() {
		control = netip.AddrPortFrom(cfg.NAS.Addr, uint16(cfg.NAS.PlexPort))
	}
	// One identity fetch per run, shared by plex-identity, nas-ping and
	// acl-blocked: it proves a subnet-routed NAS really is ours.
	proof := &checks.NASProof{
		Client:    checks.NewHTTPClient("tcp", plexTimeout),
		NAS:       control,
		MachineID: cfg.NAS.PlexMachineID,
	}

	// One round of IPv4 observer requests per run, shared by egress-ipv4
	// (addresses) and clock (Date headers).
	observers := &checks.ObserverRound{Client: checks.NewHTTPClient("tcp4", observerTimeout), Observers: cfg.Egress.ObserversV4}

	return append([]checks.Check{
		checks.Clock{Round: observers},
		checks.OnRouterCheck{
			Net:         network,
			RouterMAC:   cfg.RouterMAC,
			NeighborMAC: platform.NeighborMAC,
			Nudge:       platform.NudgeNeighbor,
		},
		checks.ClientTunnel{Net: network, NAS: cfg.NAS.Addr},
		checks.EgressV4{Round: observers, Expect: expect, Home: cfg.HomeAddr, ExitEndpoint: exitEndpoint(network)},
		checks.EgressUDP{
			Servers:      checks.DefaultSTUNServers,
			Timeout:      observerTimeout,
			Expect:       expect,
			Home:         cfg.HomeAddr,
			ExitEndpoint: exitEndpoint(network),
		},
		checks.EgressV6{
			Client:     checks.NewHTTPClient("tcp6", observerTimeout),
			Observers:  cfg.Egress.ObserversV6,
			Expect:     expect,
			HomePrefix: cfg.HomeV6,
			SourceAddr: platform.SourceAddr,
		},
		checks.FailClosed{Expect: expect, Net: network, ReadPolicy: platform.ReadPolicy, KillSwitch: cfg.KillSwitch},
		checks.LanLeak{Expect: expect, Net: network, Window: leakWindow, ReadConntrack: platform.ReadConntrack, Carried: carriedFlows,
			V6Route: func() bool {
				_, err := platform.SourceAddr(netip.MustParseAddr("2606:4700:4700::1111"))
				return err == nil
			}},
		checks.LeakWatchCheck{Watch: leakWatch},
		checks.DNSPath{
			Router:         cfg.RouterAddr,
			ReadResolvConf: func() (io.ReadCloser, error) { return os.Open("/etc/resolv.conf") },
		},
		resolverIdentity(cfg, network, system),
		checks.Sinkhole{
			Resolvers:     dnsResolvers,
			AdDomains:     cfg.DNS.AdDomains,
			ControlDomain: cfg.DNS.ControlDomain,
			Skipped:       skippedRouter,
		},
		checks.PrivateRelay{Resolver: relayResolver},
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
			Proof:        proof,
			Dialer:       &net.Dialer{},
			Control:      control,
			Targets:      withoutServices(cfg, append(aclTargets(cfg), peerTargets(cfg, network)...)),
			Offline:      offlinePeers(network),
			HostControls: hostControls(cfg),
		},
		checks.TailscaleKey{Status: func(ctx context.Context) (platform.TailscaleStatus, error) {
			return platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket)
		}},
		checks.TailnetRoutes{
			Net: network,
			Status: func(ctx context.Context) (platform.TailscaleStatus, error) {
				return platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket)
			},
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
		},
		checks.RemoteAccess{ReadUCI: platform.ReadUCI, Processes: platform.ProcessNames},
		checks.WiFiSecurity{ReadWireless: func() ([]platform.UCISection, error) { return platform.ReadUCI("wireless") }},
		checks.Firmware{Model: platform.RouterModel(), Version: platform.GLFirmware()},
	}, serviceChecks(cfg, network, proof)...)
}

// serviceChecks builds one check per configured service. The path to home
// is proven by the NAS when there is one, otherwise by the anchor service
// (config.ServiceAnchor), which is itself the one probe allowed first.
func serviceChecks(cfg *config.Config, network checks.Network, nasProof *checks.NASProof) []checks.Check {
	if len(cfg.Services) == 0 {
		return nil
	}
	// On the router, probe from its LAN address: that is how a phone's
	// request arrives at the service, and a tailnet host that cannot route
	// replies back to the LAN answers the router but not the phone.
	var source netip.Addr
	client := checks.NewHTTPClient("tcp", serviceTimeout)
	var dialer checks.Dialer = &net.Dialer{}
	if network.OnRouter && cfg.RouterAddr.IsValid() {
		source = cfg.RouterAddr
		client = checks.NewHTTPClientFrom("tcp", serviceTimeout, source)
		dialer = &net.Dialer{LocalAddr: &net.TCPAddr{IP: source.AsSlice()}}
	}
	var proof checks.Prover = nasProof
	var anchor *checks.ServiceProof
	if !cfg.NAS.Addr.IsValid() {
		if spec, ok := cfg.ServiceAnchor(); ok {
			anchor = &checks.ServiceProof{Client: client, Spec: spec}
			proof = anchor
		}
	}
	// A reachable tcp/http port per host: the positive control for blocked
	// probes and the TCP fallback for ping.
	control := map[netip.Addr]netip.AddrPort{}
	for _, s := range cfg.Services {
		if _, ok := control[s.Addr]; !ok && (s.Probe == config.ProbeTCP || s.Probe == config.ProbeHTTP) {
			control[s.Addr] = netip.AddrPortFrom(s.Addr, uint16(s.Port))
		}
	}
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

// serviceTimeout bounds one service probe.
const serviceTimeout = 5 * time.Second

// withoutServices drops ACL targets that a tcp or http service expects to
// be open: the user's explicit service wins over a default "must be
// blocked" port (NAS SSH, every peer's SSH), instead of a false fail.
// offlinePeers, on the router, lists the tailnet addresses of peers
// Tailscale reports offline: their targets cannot be tested.
func offlinePeers(network checks.Network) func(context.Context) map[netip.Addr]bool {
	if !network.OnRouter {
		return nil
	}
	return func(ctx context.Context) map[netip.Addr]bool {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		peers, err := platform.ReadTailscalePeers(ctx, platform.TailscaleSocket)
		if err != nil {
			return nil
		}
		out := map[netip.Addr]bool{}
		for _, p := range peers {
			if !p.Online {
				for _, a := range p.Addrs {
					out[a] = true
				}
			}
		}
		return out
	}
}

// hostControls maps each host with a configured tcp or http service to that
// service's port: a port known to be open, proving the host is up.
func hostControls(cfg *config.Config) map[netip.Addr]netip.AddrPort {
	out := map[netip.Addr]netip.AddrPort{}
	if cfg.NAS.Addr.IsValid() && cfg.NAS.PlexPort != 0 {
		out[cfg.NAS.Addr] = netip.AddrPortFrom(cfg.NAS.Addr, uint16(cfg.NAS.PlexPort))
	}
	for _, s := range cfg.Services {
		if (s.Probe == config.ProbeTCP || s.Probe == config.ProbeHTTP) && s.Port != 0 {
			if _, ok := out[s.Addr]; !ok {
				out[s.Addr] = netip.AddrPortFrom(s.Addr, uint16(s.Port))
			}
		}
	}
	return out
}

func withoutServices(cfg *config.Config, targets []netip.AddrPort) []netip.AddrPort {
	open := map[netip.AddrPort]bool{}
	for _, s := range cfg.Services {
		if s.Probe == config.ProbeTCP || s.Probe == config.ProbeHTTP {
			open[netip.AddrPortFrom(s.Addr, uint16(s.Port))] = true
		}
	}
	var out []netip.AddrPort
	for _, t := range targets {
		if !open[t] {
			out = append(out, t)
		}
	}
	return out
}

// peerTargets, on the router, adds every other online tailnet device (SSH
// port) to what the ACL must block: the router may reach only the NAS and
// the exit node, so a device added to the tailnet later is covered without
// a config change. A timeout means the ACL dropped it; a refusal means the
// ACL let the packet through.
// pathChange is when the switch or the tunnel last changed the path the
// router's own traffic takes, and what did it (serve only).
var pathChange struct {
	sync.Mutex
	what string
	at   time.Time
}

func notePathChange(what string) {
	pathChange.Lock()
	pathChange.what, pathChange.at = what, time.Now()
	pathChange.Unlock()
}

func lastPathChange() (string, time.Time) {
	pathChange.Lock()
	defer pathChange.Unlock()
	return pathChange.what, pathChange.at
}

// leakWatch accumulates connection table samples between runs; serve sets
// it on the router (nil in `transmog run`, where leak-watch skips).
var leakWatch *checks.LeakWatch

// carriedFlows are the LAN flows masqueraded to the WAN when the router last
// switched from direct to home (see checks.FlowSet).
var carriedFlows = &checks.FlowSet{}

// switchSettle is how long after a switch to home connections may still be
// opened outside the tunnel, while GL applies the exit node.
const switchSettle = 20 * time.Second

// recordCarriedFlows notes the flows direct mode leaves behind at a switch
// to home: those masqueraded to the WAN at the switch, and those opened
// while the exit node was being applied. Read-only: the connection table is
// not changed. cfg returns the running config.
func recordCarriedFlows(cfg func() *config.Config, scope checks.Scope) {
	carriedFlows.Replace(masqueradedLAN(cfg(), scope))
	time.AfterFunc(switchSettle, func() { carriedFlows.Add(masqueradedLAN(cfg(), scope)) })
}

// recordOutageFlows, when the tunnel is back after an outage, adds the LAN
// flows opened during it: they keep their WAN masquerade in conntrack while
// they live. leak-watch reported them as they left; from now on they are
// carried over, so one outage is not reported again each time one of them
// sends a packet. New flows take the tunnel and are judged as usual.
func recordOutageFlows(cfg func() *config.Config, scope checks.Scope) {
	carriedFlows.Add(masqueradedLAN(cfg(), scope))
}

// masqueradedLAN lists the keys of LAN flows masqueraded to the WAN now.
func masqueradedLAN(cfg *config.Config, scope checks.Scope) []string {
	flows, err := platform.ReadConntrack()
	if err != nil {
		return nil
	}
	n := snapshotNetwork(cfg, scope)
	return checks.ClassifyFlows(nil, flows, checks.LANInterfaces(n), checks.WANAddrs(n)).LeakKeys
}

// adguardConfig is where AdGuard Home keeps its settings on GL firmware.
const adguardConfig = "/etc/AdGuardHome/config.yaml"

// uplinkResolvConf lists the DNS servers the uplink's DHCP handed out.
const uplinkResolvConf = "/tmp/resolv.conf.d/resolv.conf.auto"

// resolverIdentity wires dns-resolver; on the router it also knows
// AdGuard's upstreams and can ask the uplink's own resolver.
func resolverIdentity(cfg *config.Config, network checks.Network, system checks.Resolver) checks.ResolverIdentity {
	c := checks.ResolverIdentity{Resolver: system, AllowNets: cfg.ResolverNet, PTRSuffixes: cfg.DNS.ResolverPTRSuffixes}
	if !network.OnRouter {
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

// exitEndpoint reads, on the router, the public address Tailscale reaches
// the current exit node at (see checks.EgressV4.ExitEndpoint).
func exitEndpoint(network checks.Network) func(context.Context) netip.Addr {
	if !network.OnRouter {
		return nil
	}
	return func(ctx context.Context) netip.Addr {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		peers, err := platform.ReadTailscalePeers(ctx, platform.TailscaleSocket)
		if err != nil {
			return netip.Addr{}
		}
		for _, p := range peers {
			if p.ExitNode && p.Online && p.CurAddr.IsValid() {
				return p.CurAddr.Addr().Unmap()
			}
		}
		return netip.Addr{}
	}
}

func peerTargets(cfg *config.Config, network checks.Network) []netip.AddrPort {
	if !network.OnRouter {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	peers, err := platform.ReadTailscalePeers(ctx, platform.TailscaleSocket)
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for _, p := range peers {
		if !p.Online || len(out) >= maxPeerTargets {
			continue
		}
		for _, a := range p.Addrs {
			if a.Is4() && config.IsTailnet(a) && a != cfg.NAS.Addr && a != cfg.ExitNode.Addr {
				out = append(out, netip.AddrPortFrom(a, 22))
				break
			}
		}
	}
	return out
}

// maxPeerTargets bounds the probes per run.
const maxPeerTargets = 12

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

// liveProfile replaces a config expectation with what tailscaled says, on
// the router where the real state is readable: an exit node in use means
// traffic should exit at home, none means direct. A flag always wins, and
// when tailscaled cannot be read the config value stands, labeled as such.
// With Tailscale down but home expected, egress then fails, which is the
// alarm we want.
func liveProfile(base checks.ExpectedProfile, st platform.TailscaleStatus, err error) checks.ExpectedProfile {
	if base.Source == "flag" {
		return base
	}
	switch {
	case err != nil:
		base.Source += " (tailscale unreadable)"
	case !st.Running():
		base.Source += " (tailscale " + strings.ToLower(orUnknown(st.BackendState)) + ")"
	case len(st.ExitNode) > 0:
		return checks.ExpectedProfile{Profile: config.ProfileHome, Source: "tailscale exit node " + st.ExitNode[0].String()}
	default:
		return checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "tailscale, no exit node"}
	}
	return base
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// routerState is what the router can read about the exit node: what the user
// asked for (GL's setting, written by the GL UI or the side switch), the
// switch itself, and what tailscaled is actually doing.
type routerState struct {
	intent    platform.ExitNodeIntent
	intentErr error
	switchOn  bool
	switchErr error
	ts        platform.TailscaleStatus
	tsErr     error
}

// routerProfile takes the expectation from the user's intent, not from
// tailscaled: if tailscaled silently lost the exit node, expecting "direct"
// would turn a leak into a pass. A mismatch is noted in the source, and the
// egress checks then fail on their own. Without GL's setting (another
// firmware), the tailscaled state stands in, as before.
func routerProfile(base checks.ExpectedProfile, r routerState) checks.ExpectedProfile {
	if base.Source == "flag" {
		return base
	}
	if r.intentErr != nil {
		return liveProfile(base, r.ts, r.tsErr)
	}
	sw := ""
	if r.switchErr == nil {
		sw = ", switch off"
		if r.switchOn {
			sw = ", switch on"
		}
	}
	if !r.intent.Enabled || !r.intent.ExitNode.IsValid() {
		src := "router: no exit node set"
		if !r.intent.Enabled {
			src = "router: tailscale disabled"
		}
		return checks.ExpectedProfile{Profile: config.ProfileDirect, Source: src + sw}
	}
	src := "router: exit node " + r.intent.ExitNode.String() + sw
	switch {
	case r.tsErr != nil:
		src += "; tailscaled unreadable"
	case !r.ts.Running():
		src += "; tailscale " + strings.ToLower(orUnknown(r.ts.BackendState))
	case len(r.ts.ExitNode) == 0:
		src += "; tailscaled is not using it"
	case r.ts.ExitNode[0] != r.intent.ExitNode:
		src += "; tailscaled uses " + r.ts.ExitNode[0].String()
	}
	return checks.ExpectedProfile{Profile: config.ProfileHome, Source: src}
}

// resolveExpectation reads the exit node state when running on the router.
func resolveExpectation(ctx context.Context, base checks.ExpectedProfile, scope checks.Scope) checks.ExpectedProfile {
	if scope != checks.ScopeRouter {
		return base
	}
	var r routerState
	r.intent, r.intentErr = platform.ReadExitNodeIntent()
	r.switchOn, r.switchErr = platform.SwitchOn()
	r.ts, r.tsErr = platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket)
	return routerProfile(base, r)
}

// pipeline runs one complete set of checks. `transmog run` and
// `transmog serve` share it, so both produce identical reports.
type pipeline struct {
	cfg   *config.Config
	scope checks.Scope
}

// runHooks receive live progress. Either may be nil.
type runHooks struct {
	checkDone func(checks.Result) // each result as it finishes, speed included
	started   func(ids []string)  // the check IDs about to run, in report order
	speed     func(phase string)  // speed test phase updates
}

// run executes the checks (and the speed test when asked) under the usual
// deadlines. ctx cancels the whole run early, for example on shutdown.
func (p pipeline) run(ctx context.Context, expect checks.ExpectedProfile, speed bool, h runHooks) checks.Report {
	expect = resolveExpectation(ctx, expect, p.scope)
	report := checks.Report{
		Tool: "transmog", Version: version, StartedAt: time.Now().UTC(), Scope: p.scope,
		ExpectedEgress: string(expect.Profile), ExpectedSource: expect.Source,
	}
	if expect.Profile == config.ProfileUnset {
		report.ExpectedEgress = "unset"
	}

	network := snapshotNetwork(p.cfg, p.scope)
	report.Uplink = readUplink()
	if up, ok := platform.ReadUptime(); ok && p.scope == checks.ScopeRouter {
		report.UptimeS = int64(up.Seconds())
	}
	pre := preconditions(p.scope)
	list := buildChecks(p.cfg, expect, network)
	if speed {
		list = append(list, speedCheck(p.cfg, h.speed))
	}
	if done := h.checkDone; done != nil && network.OffRouter() {
		// Live progress shows results already qualified, so a page never
		// flashes a failure that the final report turns into a warning.
		h.checkDone = func(r checks.Result) {
			checks.QualifyResult(&r)
			done(r)
		}
	}

	if h.started != nil {
		var ids []string
		for _, c := range append(append([]checks.Check{}, pre...), list...) {
			ids = append(ids, c.Info().ID)
		}
		h.started(ids)
	}

	// Preconditions first: behind a captive portal, or with no internet on
	// the uplink, every check that needs the internet skips at once with
	// the reason instead of timing out one by one.
	preCtx, cancel := context.WithTimeout(ctx, portalDeadline)
	preResults := checks.RunAll(preCtx, p.scope, pre, h.checkDone)
	cancel()
	for _, r := range preResults {
		if reason, blocked := checks.PortalBlocks(r); blocked {
			for i, c := range list {
				if c.Info().Needs == checks.NeedsInternet {
					list[i] = checks.Blocked{Check: c, Reason: reason}
				}
			}
		}
	}

	main, last := list, []checks.Check(nil)
	if speed {
		main, last = list[:len(list)-1], list[len(list)-1:]
	}
	runCtx, cancel := context.WithTimeout(ctx, runDeadline)
	report.Results = append(preResults, checks.RunAll(runCtx, p.scope, main, h.checkDone)...)
	cancel()
	report.Results = p.recheck(ctx, expect, network, report.Results, h.checkDone)
	if what, at := lastPathChange(); !at.IsZero() {
		for i := range report.Results {
			checks.ExplainPathChange(&report.Results[i], what, at, report.StartedAt)
		}
	}
	if speed {
		speedCtx, cancel := context.WithTimeout(ctx, speedDeadline)
		report.Results = append(report.Results, checks.RunAll(speedCtx, p.scope, last, h.checkDone)...)
		cancel()
	}

	report.OffRouter = checks.QualifyOffRouter(network, report.Results)
	report.Summary = checks.Summary(report.Results)
	report.DurationMS = time.Since(report.StartedAt).Milliseconds()
	return report
}

// recheck runs failed network probes once more before their failure is
// claimed (see checks.MergeRecheck). They are built afresh: the observer
// round and the NAS proof are answered once per set of checks.
func (p pipeline) recheck(ctx context.Context, expect checks.ExpectedProfile, network checks.Network, results []checks.Result, done func(checks.Result)) []checks.Result {
	at := map[string]int{}
	for i, r := range results {
		if checks.Recheckable(r) {
			at[r.ID] = i
		}
	}
	if len(at) == 0 {
		return results
	}
	select {
	case <-ctx.Done():
		return results
	case <-time.After(checks.RecheckDelay):
	}
	var again []checks.Check
	for _, c := range buildChecks(p.cfg, expect, network) {
		if _, ok := at[c.Info().ID]; ok {
			again = append(again, c)
		}
	}
	rctx, cancel := context.WithTimeout(ctx, runDeadline)
	defer cancel()
	for _, r := range checks.RunAll(rctx, p.scope, again, nil) {
		i := at[r.ID]
		results[i] = checks.MergeRecheck(results[i], r, checks.RecheckDelay)
		if done != nil {
			done(results[i])
		}
	}
	return results
}

// readUplink describes the network this run goes out on, or nil.
func readUplink() *checks.Uplink {
	u, err := platform.ReadUplink()
	if err != nil {
		return nil
	}
	return &checks.Uplink{
		Kind: u.Kind, Interface: u.Interface, Gateway: u.Gateway.String(),
		SSID: u.SSID, Band: u.Band(), SignalDBm: u.SignalDBm,
	}
}

// preconditions run before everything else and can hold the rest back.
// The portal probe leaves through the WAN (Tailscale's bypass mark), since
// the hotel's login page is only visible outside the tunnel.
func preconditions(scope checks.Scope) []checks.Check {
	client := checks.NewHTTPClient("tcp4", portalTimeout)
	if scope == checks.ScopeRouter {
		client = checks.NewHTTPClientControl("tcp4", portalTimeout, platform.MarkControl(platform.TailscaleBypassMark))
	}
	return []checks.Check{checks.CaptivePortal{Client: client, Probes: checks.DefaultPortalProbes}}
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
