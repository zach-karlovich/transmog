// Package agent runs one complete set of checks. `transmog run` and
// `transmog serve` share it, so both produce identical reports. An Agent
// also keeps the little state serve carries between runs: the leak
// watcher, flows carried over from direct mode or an outage, the last path
// change, and config errors to show on the page.
package agent

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// Run deadlines. Normal checks share one short deadline so a hung network
// call can never stall the tool; the opt-in speed test gets its own.
const (
	RunDeadline   = 10 * time.Second
	SpeedDeadline = 25 * time.Second
)

// SwitchSettle is how long after a switch to home connections may still be
// opened outside the tunnel, while GL applies the exit node.
const SwitchSettle = 20 * time.Second

// Agent runs checks for one scope. The zero value is not usable; use New.
type Agent struct {
	scope   checks.Scope
	version string

	// leakWatch accumulates connection table samples between runs; nil in
	// `transmog run`, where leak-watch skips.
	leakWatch *checks.LeakWatch
	// carried are the LAN flows masqueraded to the WAN when the router
	// last switched from direct to home, or during an outage (see
	// checks.FlowSet).
	carried checks.FlowSet

	mu         sync.Mutex
	pathWhat   string    // what last changed the router's own path
	pathAt     time.Time // and when (serve only)
	configErrs []string
}

// New returns an agent for scope; version goes into every report.
func New(scope checks.Scope, version string) *Agent {
	return &Agent{scope: scope, version: version}
}

// Scope is where this agent runs.
func (a *Agent) Scope() checks.Scope { return a.scope }

// WatchLeaks starts keeping a leak watcher, which serve samples between
// runs, and returns it.
func (a *Agent) WatchLeaks() *checks.LeakWatch {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.leakWatch == nil {
		a.leakWatch = &checks.LeakWatch{}
	}
	return a.leakWatch
}

func (a *Agent) watcher() *checks.LeakWatch {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.leakWatch
}

// SetConfigErrors records why the config did not load; reports carry them
// until a config loads (nil clears them).
func (a *Agent) SetConfigErrors(errs []string) {
	a.mu.Lock()
	a.configErrs = append([]string(nil), errs...)
	a.mu.Unlock()
}

// ConfigErrors returns the errors set by SetConfigErrors.
func (a *Agent) ConfigErrors() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.configErrs...)
}

// NotePathChange records that the switch or the tunnel just changed the
// path the router's own traffic takes, and what did it.
func (a *Agent) NotePathChange(what string) {
	a.mu.Lock()
	a.pathWhat, a.pathAt = what, time.Now()
	a.mu.Unlock()
}

func (a *Agent) lastPathChange() (string, time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pathWhat, a.pathAt
}

// Carried reports whether a flow key was carried over from direct mode or
// an outage.
func (a *Agent) Carried(key string) bool { return a.carried.Has(key) }

// RecordCarriedFlows notes the flows direct mode leaves behind at a switch
// to home: those masqueraded to the WAN at the switch, and those opened
// while the exit node was being applied. Read-only: the connection table is
// not changed. cfg returns the running config.
func (a *Agent) RecordCarriedFlows(cfg func() *config.Config) {
	keys, _ := a.masqueradedLAN(cfg())
	a.carried.Replace(keys)
	time.AfterFunc(SwitchSettle, func() {
		keys, _ := a.masqueradedLAN(cfg())
		a.carried.Add(keys)
	})
}

// RecordOutageFlows, when the tunnel is back after an outage, adds the LAN
// flows opened during it: they keep their WAN masquerade in conntrack while
// they live. leak-watch reported them as they left; from now on they are
// carried over, so one outage is not reported again each time one of them
// sends a packet. New flows take the tunnel and are judged as usual.
//
// The set is replaced, not added to. A carried flow that still lives is
// still masqueraded in the table, so the fresh list holds it; one that has
// ended drops out, and its key can no longer excuse a later connection
// with the same addresses and ports. An unreadable table changes nothing.
func (a *Agent) RecordOutageFlows(cfg func() *config.Config) {
	if keys, ok := a.masqueradedLAN(cfg()); ok {
		a.carried.Replace(keys)
	}
}

// masqueradedLAN lists the keys of LAN flows masqueraded to the WAN now;
// ok is false when the connection table could not be read.
func (a *Agent) masqueradedLAN(cfg *config.Config) (keys []string, ok bool) {
	flows, err := platform.ReadConntrack()
	if err != nil {
		return nil, false
	}
	n := a.Network(cfg)
	return checks.ClassifyFlows(nil, flows, checks.LANInterfaces(n), checks.WANAddrs(n)).LeakKeys, true
}

// Network reads local routing state once.
func (a *Agent) Network(cfg *config.Config) checks.Network {
	gw, gwErr := platform.DefaultGateway()
	locals, _ := platform.LocalAddrs() // an empty list only weakens interface names in the report
	return checks.Network{
		Gateway:    gw,
		GatewayErr: gwErr,
		RouterAddr: cfg.RouterAddr,
		OnRouter:   a.scope == checks.ScopeRouter,
		Locals:     locals,
		SourceAddr: platform.SourceAddr,
	}
}

// Hooks receive live progress. Any may be nil.
type Hooks struct {
	CheckDone func(checks.Result) // each result as it finishes, speed included
	Started   func(ids []string)  // the check IDs about to run, in report order
	Speed     func(phase string)  // speed test phase updates
}

// tailscaleTimeout bounds the one tailscaled read per run.
const tailscaleTimeout = 2 * time.Second

// Run executes the checks (and the speed test when asked) under the usual
// deadlines. ctx cancels the whole run early, for example on shutdown.
func (a *Agent) Run(ctx context.Context, cfg *config.Config, base checks.ExpectedProfile, speed bool, h Hooks) checks.Report {
	if platform.ComputerMode && a.scope == checks.ScopeComputer {
		return a.runComputer(ctx, cfg, base, speed, h)
	}
	tsCtx, cancel := context.WithTimeout(ctx, tailscaleTimeout)
	ts := platform.ReadTailscale(tsCtx, platform.TailscaleSocket) // the one snapshot this run uses
	cancel()
	network := a.Network(cfg)
	in := readInputs(a.scope, cfg, ts, network)
	expect := Resolve(base, in)

	report := checks.Report{
		Tool: "transmog", Version: a.version, StartedAt: time.Now().UTC(), Scope: a.scope,
		ExpectedEgress: string(expect.Profile), ExpectedSource: expect.Source,
		Tunnel: expect.Tunnel.Kind, TunnelInterface: expect.Tunnel.Interface,
		ConfigErrors: a.ConfigErrors(), ConfigNotes: cfg.Notes(), Fixes: intentFixes(cfg, in),
	}
	if expect.Profile == config.ProfileUnset {
		report.ExpectedEgress = "unset"
	}

	report.Uplink = readUplink()
	if up, ok := platform.ReadUptime(); ok && a.scope == checks.ScopeRouter {
		report.UptimeS = int64(up.Seconds())
	}
	w := wiring{cfg: cfg, expect: expect, net: network, ts: ts, wg: in.WireGuard, wgErr: in.WireGuardErr, leakWatch: a.watcher(), carried: &a.carried}
	pre := preconditions(a.scope, expect)
	list := w.checks()
	if speed {
		list = append(list, speedCheck(cfg, h.Speed))
	}
	if done := h.CheckDone; done != nil && network.OffRouter() {
		// Live progress shows results already qualified, so a page never
		// flashes a failure that the final report turns into a warning.
		h.CheckDone = func(r checks.Result) {
			checks.QualifyResult(&r)
			done(r)
		}
	}
	if h.Started != nil {
		var ids []string
		for _, c := range append(append([]checks.Check{}, pre...), list...) {
			ids = append(ids, c.Info().ID)
		}
		h.Started(ids)
	}

	preResults := a.runPreconditions(ctx, pre, list, h.CheckDone)

	checksList, last := list, []checks.Check(nil)
	if speed {
		checksList, last = list[:len(list)-1], list[len(list)-1:]
	}
	runCtx, cancel := context.WithTimeout(ctx, RunDeadline)
	report.Results = append(preResults, checks.RunAll(runCtx, a.scope, checksList, h.CheckDone)...)
	cancel()
	report.Results = a.recheck(ctx, w, report.Results, h.CheckDone)
	if what, at := a.lastPathChange(); !at.IsZero() {
		for i := range report.Results {
			checks.ExplainPathChange(&report.Results[i], what, at, report.StartedAt)
		}
	}
	if speed {
		speedCtx, cancel := context.WithTimeout(ctx, SpeedDeadline)
		report.Results = append(report.Results, checks.RunAll(speedCtx, a.scope, last, h.CheckDone)...)
		cancel()
	}

	if a.scope == checks.ScopeRouter && expect.Profile == config.ProfileHome {
		setting := cfg.KillSwitch
		if expect.Tunnel.Kind == checks.TunnelWireGuard {
			// transmog's own kill switch is for Tailscale; a WireGuard
			// tunnel has GL's, or none.
			setting = expect.Tunnel.KillSwitch
		}
		report.KillSwitch = killSwitchState(setting, report.Results)
	}
	report.OffRouter = checks.QualifyOffRouter(network, report.Results)
	report.Summary = checks.Summary(report.Results)
	report.DurationMS = time.Since(report.StartedAt).Milliseconds()
	return report
}

// killSwitchState is the kill switch vital: what fail-closed found the LAN
// does when the tunnel drops ("on": held, "off": it leaks), read from the
// rules (and, for GL's WireGuard client, its own setting), never assumed
// from transmog's. When fail-closed did not
// get that far (skipped, rules unreadable, leaking now), the setting is
// shown and labeled as one: "on (setting)" or "off (setting)".
func killSwitchState(setting bool, results []checks.Result) string {
	for _, r := range results {
		if r.ID != "fail-closed" || r.Status == checks.Skip {
			continue
		}
		switch v := r.Value; {
		case strings.HasPrefix(v, "fail-closed"), strings.HasPrefix(v, "tunnel down, LAN held"):
			return "on"
		case strings.HasPrefix(v, "in tunnel"), strings.HasPrefix(v, "fail-open"), strings.HasPrefix(v, "tunnel down"):
			return "off"
		}
	}
	return map[bool]string{true: "on (setting)", false: "off (setting)"}[setting]
}

// runPreconditions runs the captive portal probe first: behind a portal, or
// with no internet on the uplink, every check in list that needs the
// internet is replaced by a skip with the reason, instead of timing out one
// by one (see checks.SkipBlocked for the one exception).
func (a *Agent) runPreconditions(ctx context.Context, pre, list []checks.Check, done func(checks.Result)) []checks.Result {
	preCtx, cancel := context.WithTimeout(ctx, portalDeadline)
	results := checks.RunAll(preCtx, a.scope, pre, done)
	cancel()
	for _, r := range results {
		checks.SkipBlocked(list, r)
	}
	return results
}

// recheck runs failed network probes once more before their failure is
// claimed (see checks.MergeRecheck). They are built afresh: the observer
// round and the NAS proof are answered once per set of checks.
func (a *Agent) recheck(ctx context.Context, w wiring, results []checks.Result, done func(checks.Result)) []checks.Result {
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
	for _, c := range w.checks() {
		if _, ok := at[c.Info().ID]; ok {
			again = append(again, c)
		}
	}
	rctx, cancel := context.WithTimeout(ctx, RunDeadline)
	defer cancel()
	for _, r := range checks.RunAll(rctx, a.scope, again, nil) {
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
