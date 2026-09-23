package main

import (
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// Per-request timeouts for the wired clients.
const (
	observerTimeout = 5 * time.Second
	plexTimeout     = 3 * time.Second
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
	system := net.DefaultResolver

	// DNS checks ask the system resolver and, when we are on the Beryl's LAN,
	// the Beryl directly, so a failure can be attributed.
	dnsResolvers := []checks.NamedResolver{{Name: "system", Resolver: system}}
	skippedBeryl := ""
	switch {
	case network.OnRouter:
		// On the router the system resolver already is AdGuard.
	case network.OnBerylLAN():
		dnsResolvers = append(dnsResolvers, checks.NamedResolver{
			Name: "beryl " + cfg.RouterAddr.String(), Resolver: checks.NewDirectResolver(netip.AddrPortFrom(cfg.RouterAddr, 53))})
	default:
		skippedBeryl = "direct query to the Beryl skipped: not on its LAN"
	}

	// Private Relay is a property of the network's resolver: ask the Beryl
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

	return []checks.Check{
		checks.OnBeryl{
			Net:         network,
			RouterMAC:   cfg.RouterMAC,
			NeighborMAC: platform.NeighborMAC,
			Nudge:       platform.NudgeNeighbor,
		},
		checks.ClientTunnel{Net: network, NAS: cfg.NAS.Addr},
		checks.EgressV4{
			Client:    checks.NewHTTPClient("tcp4", observerTimeout),
			Observers: cfg.Egress.ObserversV4,
			Expect:    expect,
			Home:      cfg.HomeAddr,
		},
		checks.EgressV6{
			Client:     checks.NewHTTPClient("tcp6", observerTimeout),
			Observers:  cfg.Egress.ObserversV6,
			Expect:     expect,
			HomePrefix: cfg.HomeV6,
			SourceAddr: platform.SourceAddr,
		},
		checks.DNSPath{
			Router:         cfg.RouterAddr,
			ReadResolvConf: func() (io.ReadCloser, error) { return os.Open("/etc/resolv.conf") },
		},
		checks.ResolverIdentity{
			Resolver:    system,
			AllowNets:   cfg.ResolverNet,
			PTRSuffixes: cfg.DNS.ResolverPTRSuffixes,
		},
		checks.Sinkhole{
			Resolvers:     dnsResolvers,
			AdDomains:     cfg.DNS.AdDomains,
			ControlDomain: cfg.DNS.ControlDomain,
			Skipped:       skippedBeryl,
		},
		checks.PrivateRelay{Resolver: relayResolver},
		checks.PlexDirect{Resolvers: dnsResolvers, NAS: cfg.NAS.Addr},
		checks.NASPing{Net: network, Proof: proof, NAS: cfg.NAS.Addr, PlexPort: cfg.NAS.PlexPort, Ping: platform.Ping},
		checks.PlexIdentity{Net: network, Proof: proof},
		checks.ACLBlocked{
			Net:     network,
			Proof:   proof,
			Dialer:  &net.Dialer{},
			Control: control,
			Targets: aclTargets(cfg),
		},
	}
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
