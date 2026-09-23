package main

import (
	"context"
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
	report := checks.Report{
		Tool: "transmog", Version: version, StartedAt: time.Now().UTC(), Scope: p.scope,
		ExpectedEgress: string(expect.Profile), ExpectedSource: expect.Source,
	}
	if expect.Profile == config.ProfileUnset {
		report.ExpectedEgress = "unset"
	}

	network := snapshotNetwork(p.cfg, p.scope)
	list := buildChecks(p.cfg, expect, network)
	if speed {
		list = append(list, speedCheck(p.cfg, h.speed))
	}
	if h.started != nil {
		ids := make([]string, len(list))
		for i, c := range list {
			ids[i] = c.Info().ID
		}
		h.started(ids)
	}

	main, last := list, []checks.Check(nil)
	if speed {
		main, last = list[:len(list)-1], list[len(list)-1:]
	}
	runCtx, cancel := context.WithTimeout(ctx, runDeadline)
	report.Results = checks.RunAll(runCtx, p.scope, main, h.checkDone)
	cancel()
	if speed {
		speedCtx, cancel := context.WithTimeout(ctx, speedDeadline)
		report.Results = append(report.Results, checks.RunAll(speedCtx, p.scope, last, h.checkDone)...)
		cancel()
	}

	report.OffBeryl = checks.QualifyOffBeryl(network, report.Results)
	report.Summary = checks.Summary(report.Results)
	return report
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
