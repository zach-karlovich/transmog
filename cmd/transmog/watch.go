package main

// The watcher samples the tunnel and the uplink every few seconds on the
// router and records changes in the journal, so a drop between scheduled
// runs is still visible (and survives a reboot). A change counts only once
// it is seen twice in a row, so a single slow answer is not an outage.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
)

const watchEvery = 10 * time.Second

// bootWindow: a service start this soon after boot is a router start.
const bootWindow = 5 * time.Minute

// watchLeaks samples the connection table every watchEvery for leak-watch
// (read-only), pausing unless the profile is home, and puts each flow first
// seen leaving via the WAN in the journal.
func watchLeaks(ctx context.Context, ag *agent.Agent, w *checks.LeakWatch, cfg func() *config.Config, intent *serve.IntentBox, j *serve.Journal) {
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	for {
		if flows, err := platform.ReadConntrack(); err == nil {
			c := cfg()
			n := ag.Network(c)
			fresh := w.Sample(checks.LeakSample{
				Flows: flows, LANs: checks.LANInterfaces(n), WAN: checks.WANAddrs(n), Carried: ag.Carried,
				Pause: leakPause(intent.Get(), time.Now()), At: time.Now(),
			})
			if len(fresh) > 0 {
				line := checks.LeakLine(fresh)
				if c.Page.MaskIPs {
					line = checks.MaskPublicIPs(line)
				}
				j.Add("leak", line)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// leakPause says why leak-watch should not judge a sample, or "" to judge
// it: only under the home profile, and not while the switch is moving or
// within agent.SwitchSettle of the profile changing. Connections opened
// while GL applies the exit node leave via the WAN by design;
// RecordCarriedFlows marks them carried over when the window ends.
func leakPause(in *serve.Intent, now time.Time) string {
	switch {
	case in == nil:
		return checks.PauseUnknown
	case in.Profile == string(config.ProfileNone):
		return checks.PauseNoTunnel
	case in.Profile != string(config.ProfileHome):
		return checks.PauseDirect
	case in.Moving != "" || now.Sub(in.Since) < agent.SwitchSettle:
		return checks.PauseSettling
	}
	return ""
}

// settleMax bounds how long a run waits for the links to settle. A tunnel
// still down after it is an outage, and the run reports it.
const settleMax = 60 * time.Second

// settled reports whether a sample is worth running checks against: the
// uplink is up and the tunnel is up, off by choice or absent, not coming
// back.
func (s linkState) settled() bool {
	return s.uplink != "none" && !strings.HasPrefix(s.tunnel, "down")
}

// waitSettled returns once the links are settled, or after settleMax.
func waitSettled(ctx context.Context) {
	deadline := time.Now().Add(settleMax)
	for time.Now().Before(deadline) {
		if sampleLinks(ctx, func() bool { return true }).settled() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// settledKicks forwards each kick (WAN up, "Run now" over SIGUSR1) once the
// links are settled: the WAN-up hotplug fires while GL restarts Tailscale.
func settledKicks(ctx context.Context, in <-chan struct{}) <-chan struct{} {
	if in == nil {
		return nil
	}
	out := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-in:
			}
			waitSettled(ctx)
			select {
			case out <- struct{}{}:
			default: // a run is already queued
			}
		}
	}()
	return out
}

// linkState is one sample: human-readable, compared as strings.
type linkState struct {
	tunnel string // "up via 100.64.0.20", "off (no exit node set)", "none (no tunnel)", "down: ..."
	uplink string // "Wi-Fi CoffeeShop via 10.20.0.1", "eth1 via 172.20.10.1", or "none"
}

// sampleLinks reads the tunnel and the uplink. Read-only and cheap: the
// LocalAPI socket, GL's settings file, one routing table read and two
// wireless ioctls. mask hides the Wi-Fi name (page.mask_ips).
func sampleLinks(ctx context.Context, mask func() bool) linkState {
	var s linkState
	if u, err := platform.ReadUplink(); err == nil {
		s.uplink = uplinkName(u, mask()) + " via " + u.Gateway.String()
	} else {
		s.uplink = "none"
	}
	intent, intentErr := platform.ReadExitNodeIntent()
	switch {
	case intentErr == nil && !intent.Enabled:
		s.tunnel = "none (tailscale disabled)"
		return s
	case intentErr == nil && !intent.ExitNode.IsValid():
		s.tunnel = "off (no exit node set)"
		return s
	}
	ts := platform.ReadTailscale(ctx, platform.TailscaleSocket)
	st := ts.Status
	if intentErr != nil {
		// Not GL firmware: no setting says a tunnel is wanted, so go by
		// tailscaled. Without one there is no tunnel to wait for or to
		// report as down.
		switch {
		case ts.Absent:
			s.tunnel = "none (no tunnel)"
			return s
		case ts.Running() && len(st.ExitNode) == 0:
			s.tunnel = "off (no exit node in use)"
			return s
		}
	}
	pol, perr := platform.ReadPolicy()
	switch {
	case ts.Err != nil:
		s.tunnel = "down: tailscaled not answering"
	case !st.Running():
		s.tunnel = "down: tailscale " + strings.ToLower(orUnknown(st.BackendState))
	case len(st.ExitNode) == 0:
		s.tunnel = "down: tailscale has no exit node"
	case !st.ExitNodeOnline:
		s.tunnel = "down: exit node " + st.ExitNode[0].String() + " offline"
	case perr == nil && !hasTailscaleRoute(pol):
		s.tunnel = "down: no tunnel route"
	default:
		s.tunnel = "up via " + st.ExitNode[0].String()
	}
	return s
}

// watchLinks records tunnel and uplink changes. onTunnel runs after a
// tunnel change is recorded (to schedule a run); up is whether the tunnel
// is now up.
func watchLinks(ctx context.Context, j *serve.Journal, mask func() bool, onTunnel func(up bool)) {
	cur := sampleLinks(ctx, mask)
	// A router boot is always worth a line (it may follow an outage). A
	// plain service restart (a deploy) is only if the state changed.
	state := fmt.Sprintf("tunnel %s, uplink %s", cur.tunnel, cur.uplink)
	switch last := j.Recent(1); {
	case platform.Uptime() < bootWindow:
		j.Add("service", "router started: "+state)
	case len(last) == 0 || !strings.HasSuffix(last[0].Text, state):
		j.Add("service", "service started: "+state)
	}
	var pending linkState
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s := sampleLinks(ctx, mask)
		if s == cur {
			pending = linkState{}
			continue
		}
		if s != pending { // first sighting: wait for confirmation
			pending = s
			continue
		}
		if s.uplink != cur.uplink {
			j.Add("uplink", "uplink "+s.uplink+" (was "+cur.uplink+")")
		}
		if s.tunnel != cur.tunnel {
			j.Add("tunnel", "tunnel "+s.tunnel)
			if onTunnel != nil {
				onTunnel(strings.HasPrefix(s.tunnel, "up"))
			}
		}
		cur, pending = s, linkState{}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// uplinkName is the uplink as the journal names it: the Wi-Fi network when
// known (signal and band change too often to be worth a line), otherwise
// the interface.
func uplinkName(u platform.Uplink, mask bool) string {
	if u.Kind != "wifi" || strings.TrimSpace(u.SSID) == "" {
		return u.Interface
	}
	c := checks.Uplink{SSID: u.SSID}
	if mask {
		checks.MaskUplink(&c)
	}
	return "Wi-Fi " + strings.TrimSpace(c.SSID)
}
