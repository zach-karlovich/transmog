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

	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
)

const watchEvery = 10 * time.Second

// bootWindow: a service start this soon after boot is a router start.
const bootWindow = 5 * time.Minute

// linkState is one sample: human-readable, compared as strings.
type linkState struct {
	tunnel string // "up via homepi-ip", "off (no exit node set)", "down: ..."
	uplink string // "apclix0 via 172.20.10.1", or "none"
}

// sampleLinks reads the tunnel and the uplink. Read-only and cheap: the
// LocalAPI socket, GL's settings file and one netlink dump.
func sampleLinks(ctx context.Context) linkState {
	var s linkState
	if gw, err := platform.DefaultGateway(); err == nil {
		s.uplink = gw.Interface + " via " + gw.IP.String()
	} else {
		s.uplink = "none"
	}
	intent, err := platform.ReadExitNodeIntent()
	if err == nil && (!intent.Enabled || !intent.ExitNode.IsValid()) {
		s.tunnel = "off (no exit node set)"
		return s
	}
	st, err := platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket)
	pol, perr := platform.ReadPolicy()
	switch {
	case err != nil:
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
// tunnel change is recorded (to schedule a run).
func watchLinks(ctx context.Context, j *serve.Journal, onTunnel func()) {
	cur := sampleLinks(ctx)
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
		s := sampleLinks(ctx)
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
				onTunnel()
			}
		}
		cur, pending = s, linkState{}
	}
}
