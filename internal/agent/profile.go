package agent

// The expected profile: what this run should find. A flag wins, then an
// explicit config value, then what the router or tailscaled says. On the
// router, the user's intent (GL's exit node setting, written by the GL
// admin panel or the side switch) outranks what tailscaled is doing: if
// tailscaled silently lost the exit node, expecting "direct" would turn a
// leak into a pass.

import (
	"fmt"
	"net/netip"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// ExpectedProfile is the expectation before the run looks at the system:
// the --expect flag over config, with the source recorded either way. An
// unset profile is resolved by each run (see Resolve).
func ExpectedProfile(cfg *config.Config, flagValue string) (checks.ExpectedProfile, error) {
	if flagValue != "" {
		p, err := config.ParseProfile(flagValue)
		if err != nil {
			return checks.ExpectedProfile{}, fmt.Errorf("--expect: %w", err)
		}
		if p != config.ProfileUnset { // --expect auto means: as if no flag
			return checks.ExpectedProfile{Profile: p, Source: "flag"}, nil
		}
	}
	if cfg.Profile != config.ProfileUnset {
		return checks.ExpectedProfile{Profile: cfg.Profile, Source: "config"}, nil
	}
	return checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}, nil
}

// Inputs is what a run can read about the tunnel.
type Inputs struct {
	Router bool // running on the router
	// Intent is GL's exit node setting; IntentErr is set without GL
	// firmware (or off the router).
	Intent    platform.ExitNodeIntent
	IntentErr error
	SwitchOn  bool
	SwitchErr error
	TS        platform.TailscaleState
	// TunnelConfigured: config names a home IP, exit node or NAS, so a
	// tunnel is meant to exist even when this device cannot see it. In
	// auto mode it turns "no tunnel" into "direct": a tunnel that is set
	// up but off is unprotected, not absent.
	TunnelConfigured bool
	// OtherVPN is the interface of a VPN other than Tailscale that the
	// router sends LAN traffic into now (checks.ForeignTunnel); "" when
	// there is none, or off the router.
	OtherVPN string
}

// TunnelConfigured reports whether config describes a tunnel setup.
func TunnelConfigured(cfg *config.Config) bool {
	return cfg.HomeAddr.IsValid() || cfg.ExitNode.Addr.IsValid() || cfg.NAS.Addr.IsValid()
}

// Resolve turns the expectation into the profile a run judges by. It is
// pure, so every combination is table-tested.
//
// A VPN transmog does not check changes no profile: under none and direct
// it is named in the result, so the headline cannot say that traffic exits
// directly while the router sends it into that VPN.
func Resolve(base checks.ExpectedProfile, in Inputs) checks.ExpectedProfile {
	p := resolve(base, in)
	if in.OtherVPN != "" && (p.Profile == config.ProfileNone || p.Profile == config.ProfileDirect) {
		p.Tunnel = checks.Tunnel{Kind: checks.TunnelOther, Interface: in.OtherVPN}
		p.Source += "; another VPN carries LAN traffic (" + in.OtherVPN + ")"
	}
	return p
}

func resolve(base checks.ExpectedProfile, in Inputs) checks.ExpectedProfile {
	if base.Source == "flag" || base.Profile == config.ProfileNone {
		return base
	}
	if in.Router && in.IntentErr == nil {
		return routerProfile(base, in)
	}
	explicit := base.Profile != config.ProfileUnset
	if !in.Router && explicit {
		// A laptop cannot see the router's exit node: config stands.
		return base
	}
	ts := in.TS
	switch {
	case ts.Running() && len(ts.Status.ExitNode) > 0:
		return checks.ExpectedProfile{Profile: config.ProfileHome, Source: "tailscale exit node " + ts.Status.ExitNode[0].String()}
	case ts.Running():
		return checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "tailscale, no exit node"}
	}
	state := tailscaleState(ts)
	switch {
	case explicit:
		// With Tailscale down but home expected, egress then fails, which
		// is the alarm we want.
		base.Source += " (" + state + ")"
		return base
	case in.Router && in.TunnelConfigured:
		return checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "router: " + state + ", tunnel configured"}
	case in.TunnelConfigured:
		return checks.ExpectedProfile{Profile: config.ProfileUnset,
			Source: "auto: the router's exit node setting is not readable from this device"}
	case ts.Absent:
		return checks.ExpectedProfile{Profile: config.ProfileNone, Source: "auto: no tunnel found"}
	}
	return checks.ExpectedProfile{Profile: config.ProfileNone, Source: "auto: " + state}
}

// tailscaleState names a tailscaled that is not connected.
func tailscaleState(ts platform.TailscaleState) string {
	switch {
	case ts.Absent:
		return "tailscale not installed"
	case ts.Err != nil:
		return "tailscale unreadable"
	}
	return "tailscale " + ts.Status.State()
}

// routerProfile takes the expectation from GL's setting. A mismatch with
// tailscaled is noted in the source, and the egress checks then fail on
// their own. Tailscale disabled in GL means no tunnel, unless config sets a
// profile or describes a tunnel: then it is direct, and the headline says
// unprotected.
func routerProfile(base checks.ExpectedProfile, in Inputs) checks.ExpectedProfile {
	sw := ""
	if in.SwitchErr == nil {
		sw = ", switch off"
		if in.SwitchOn {
			sw = ", switch on"
		}
	}
	switch {
	case !in.Intent.Enabled && base.Profile == config.ProfileUnset && in.TunnelConfigured:
		return checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "router: tailscale disabled, tunnel configured" + sw}
	case !in.Intent.Enabled && base.Profile == config.ProfileUnset:
		return checks.ExpectedProfile{Profile: config.ProfileNone, Source: "router: tailscale disabled" + sw}
	case !in.Intent.Enabled:
		return checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "router: tailscale disabled" + sw}
	case !in.Intent.ExitNode.IsValid():
		return checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "router: no exit node set" + sw}
	}
	src := "router: exit node " + in.Intent.ExitNode.String() + sw
	st := in.TS.Status
	switch {
	case in.TS.Err != nil:
		src += "; " + tailscaleState(in.TS)
	case !st.Running():
		src += "; tailscale " + st.State()
	case len(st.ExitNode) == 0:
		src += "; tailscaled is not using it"
	case st.ExitNode[0] != in.Intent.ExitNode:
		src += "; tailscaled uses " + st.ExitNode[0].String()
	}
	return checks.ExpectedProfile{Profile: config.ProfileHome, Source: src}
}

// readInputs reads the router's intent, its switch and where its routing
// tables send LAN traffic (router only) around a tailscaled snapshot taken
// by the caller.
func readInputs(scope checks.Scope, cfg *config.Config, ts platform.TailscaleState, network checks.Network) Inputs {
	in := Inputs{Router: scope == checks.ScopeRouter, TS: ts, TunnelConfigured: TunnelConfigured(cfg)}
	if !in.Router {
		in.IntentErr = errNotRouter
		return in
	}
	in.Intent, in.IntentErr = platform.ReadExitNodeIntent()
	in.SwitchOn, in.SwitchErr = platform.SwitchOn()
	if pol, err := platform.ReadPolicy(); err == nil {
		in.OtherVPN = checks.ForeignTunnel(pol, checks.LANInterfaces(network))
	}
	return in
}

var errNotRouter = fmt.Errorf("not on the router")

// intentFixes offers the exit node GL is set to use when config does not
// name one: without exit_node.host the side switch can only restore the
// exit node it last turned off, and a fresh router has none saved.
func intentFixes(cfg *config.Config, in Inputs) []checks.Fix {
	if !in.Router || in.IntentErr != nil || !in.Intent.ExitNode.IsValid() || cfg.ExitNode.Addr.IsValid() {
		return nil
	}
	return []checks.Fix{{
		Key:   "exit_node.host",
		Value: in.Intent.ExitNode.String(),
		Why:   "the exit node the router is set to use; pinned here, the side switch always turns this one back on",
	}}
}

// RouterDetector finds the router's LAN address for an empty
// router_lan_ip: br-lan's (or the UCI setting) on the router. A laptop gets
// none, so config falls back to the GL.iNet factory address: the default
// gateway would make any network look like the travel router, and config
// validation would depend on where the laptop happens to be.
func RouterDetector(scope checks.Scope) config.RouterDetector {
	if scope != checks.ScopeRouter {
		return nil
	}
	return func() (netip.Addr, string) {
		a, from, err := platform.RouterLANAddr()
		if err != nil {
			return netip.Addr{}, ""
		}
		return a, from
	}
}
