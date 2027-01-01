package main

// The watcher samples the tunnel and the uplink every few seconds on the
// router and records changes in the journal, so a drop between scheduled
// runs is still visible (and survives a reboot). A change counts only once
// it is seen twice in a row, so a single slow answer is not an outage. The
// leak watcher also listens to the kernel's new-connection events, so a
// flow too short to be seen in two table reads is still judged.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
)

const watchEvery = 10 * time.Second

// leakLineEvery is the least time between two leak lines in the journal.
// The first leak is written at once; the check's own result lists them all.
const leakLineEvery = time.Minute

// leakLines holds back the journal's leak lines. While Tailscale's rules
// are gone every new LAN connection is a leak, and a journal line is a
// write to flash, so leaks seen within leakLineEvery of the last line wait
// for the next one. It is used from the watcher's one goroutine, which
// calls add at least every watchEvery, so nothing waits much longer.
type leakLines struct {
	pending []string
	last    time.Time
}

// add notes fresh leaks and returns the ones to write now, if a line is due.
func (l *leakLines) add(fresh []string, now time.Time) []string {
	l.pending = append(l.pending, fresh...)
	if len(l.pending) == 0 || now.Sub(l.last) < leakLineEvery {
		return nil
	}
	due := l.pending
	l.pending, l.last = nil, now
	return due
}

// bootWindow: a service start this soon after boot is a router start.
const bootWindow = 5 * time.Minute

// watchLeaks feeds leak-watch (read-only): every new connection the kernel
// reports, as it opens, and a read of the connection table every
// watchEvery, which is the whole feed where events are not available and
// the catch-up after a missed one. It pauses unless the profile is home and
// puts the flows first seen leaving via the WAN in the journal, one line a
// minute at most.
func watchLeaks(ctx context.Context, ag *agent.Agent, w *checks.LeakWatch, cfg func() *config.Config, intent *serve.IntentBox, j *serve.Journal, logger *log.Logger) {
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	var lines leakLines
	leakFeed{
		read:   platform.ReadConntrack,
		events: leakEvents(ctx, logger),
		tick:   t.C,
		sides:  func() leakSides { return sidesOf(ag.Network(cfg())) },
		judge: func(flows []platform.Flow, sd leakSides, event bool) {
			now := time.Now()
			s := checks.LeakSample{
				Flows: flows, LANs: sd.lans, WAN: sd.wan, Own: sd.own, Carried: ag.Carried,
				Pause: leakPause(intent.Get(), now), At: now,
			}
			var fresh []string
			if event {
				fresh = w.Observe(s)
			} else {
				fresh = w.Sample(s)
			}
			if due := lines.add(fresh, now); len(due) > 0 {
				line := checks.LeakLine(due)
				if cfg().Page.MaskIPs {
					line = checks.MaskPublicIPs(line)
				}
				j.Add("leak", line)
			}
		},
		now:    time.Now,
		logger: logger,
	}.run(ctx)
}

// leakSides is what a flow is judged against: the LAN bridges, the WAN
// addresses and the router's own addresses. Finding them takes a routing
// table read and an interface list, so they are refreshed with each table
// read and reused for the events in between.
type leakSides struct {
	lans []checks.LANSide
	wan  []platform.LocalAddr
	own  []netip.Addr
}

func sidesOf(n checks.Network) leakSides {
	return leakSides{lans: checks.LANInterfaces(n), wan: checks.WANAddrs(n), own: checks.OwnAddrs(n)}
}

// lanSourced reports whether a flow comes from a LAN device: from a LAN
// bridge's subnet, to somewhere off it, and not from the router itself.
func (sd leakSides) lanSourced(f platform.Flow) bool {
	if slices.Contains(sd.own, f.OrigSrc) {
		return false
	}
	in := func(a netip.Addr) bool {
		for _, l := range sd.lans {
			if l.Prefix.Contains(a) {
				return true
			}
		}
		return false
	}
	return in(f.OrigSrc) && !in(f.OrigDst)
}

// eventsQuiet is how long the event feed may stay silent while the table
// shows new LAN connections before the log says events seem unavailable.
const eventsQuiet = 5 * time.Minute

// leakFeed drives leak-watch. The table is read once at start and once per
// tick; events are only judged, with the sides of the last tick, so a busy
// LAN costs no extra table reads. Its inputs are fields so a test can count
// them.
type leakFeed struct {
	read   func() ([]platform.Flow, error) // the connection table
	events <-chan []platform.Flow          // new connections; nil when not subscribed
	tick   <-chan time.Time
	sides  func() leakSides
	judge  func(flows []platform.Flow, sd leakSides, event bool)
	now    func() time.Time
	logger *log.Logger
}

func (f leakFeed) run(ctx context.Context) {
	events := f.events
	sides := f.sides()
	var prev map[string]bool // LAN flow keys in the last table read
	lastEvent := f.now()
	fresh := 0 // LAN flows new in the table since the last event
	warned := false
	table := func() {
		flows, err := f.read()
		if err != nil {
			return
		}
		cur := map[string]bool{}
		for _, fl := range flows {
			if sides.lanSourced(fl) {
				k := fl.Key()
				cur[k] = true
				if prev != nil && !prev[k] {
					fresh++
				}
			}
		}
		prev = cur
		f.judge(flows, sides, false)
	}
	table()
	for {
		select {
		case <-ctx.Done():
			return
		case flows, ok := <-events:
			if !ok {
				events = nil // the feed ended: table reads alone from here
				continue
			}
			lastEvent, fresh = f.now(), 0
			f.judge(flows, sides, true)
		case <-f.tick:
			sides = f.sides()
			table()
			// The subscription succeeds even where the kernel never sends
			// an event (nf_conntrack_netlink not loaded). New LAN flows in
			// the table with no event for a while give that away.
			if events != nil && !warned && fresh > 0 && f.now().Sub(lastEvent) >= eventsQuiet {
				warned = true
				f.logger.Printf("leak-watch: no new-connection event in %s while the table showed %d new LAN connections; "+
					"events seem unavailable (is kmod-nf-conntrack-netlink installed?), so the table read every %s is the whole feed",
					eventsQuiet, fresh, watchEvery)
			}
		}
	}
}

// leakEvents subscribes to the kernel's new-connection events and delivers
// them in batches. Where the subscription is not possible (no
// CAP_NET_ADMIN, not Linux) it says so once and returns nil: the table
// reads alone remain, as before. A buffer overrun is logged (the next table
// read catches up), a damaged datagram is logged once and the flows parsed
// before the damage still count; either way the subscription goes on. Only
// its end (Close, ctx) or a failing socket ends the feed.
func leakEvents(ctx context.Context, logger *log.Logger) <-chan []platform.Flow {
	ev, err := platform.OpenConntrackEvents()
	if err != nil {
		logger.Printf("leak-watch: reading the connection table every %s only: %v", watchEvery, err)
		return nil
	}
	if platform.ConntrackEventsModuleMissing() {
		logger.Printf("leak-watch: the kernel module nf_conntrack_netlink is not loaded, so new-connection events may never arrive "+
			"(install kmod-nf-conntrack-netlink); until then the table read every %s is the whole feed", watchEvery)
	} else {
		logger.Printf("leak-watch: listening for new connections")
	}
	out := make(chan []platform.Flow, 64)
	go func() {
		<-ctx.Done()
		ev.Close()
	}()
	go func() {
		defer close(out)
		overruns, malformed := 0, 0
		for {
			flows, err := ev.Next()
			switch {
			case errors.Is(err, platform.ErrConntrackOverrun):
				if overruns++; overruns == 1 || overruns%100 == 0 {
					logger.Printf("leak-watch: %v (%d so far); the next table read catches up", err, overruns)
				}
				continue
			case errors.Is(err, os.ErrClosed), ctx.Err() != nil:
				return
			case errors.Is(err, platform.ErrConntrackMalformed):
				if malformed++; malformed == 1 {
					logger.Printf("leak-watch: %v; the rest of that datagram is skipped and listening goes on (logged once)", err)
				}
			case err != nil:
				logger.Printf("leak-watch: events stopped, reading the table every %s only: %v", watchEvery, err)
				return
			}
			if len(flows) == 0 {
				continue
			}
			select {
			case out <- flows:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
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
	tunnel string // "up via 100.64.0.20", "off (no exit node set)", "not set up", "down: ..."
	uplink string // "Wi-Fi CoffeeShop via 10.20.0.1", "eth1 via 172.20.10.1", or "none"
}

// sampleLinks reads the tunnel and the uplink. Read-only and cheap: the
// LocalAPI socket, GL's settings file, one routing table read and two
// wireless ioctls. mask hides the Wi-Fi name (page.mask_ips).
func sampleLinks(ctx context.Context, mask func() bool) linkState {
	var s linkState
	if u, err := platform.ReadUplink(); err == nil {
		m := mask()
		gw := u.Gateway.String()
		if m {
			gw = checks.MaskPublicIPs(gw)
		}
		s.uplink = uplinkName(u, m) + " via " + gw
	} else {
		s.uplink = "none"
	}
	intent, intentErr := platform.ReadExitNodeIntent()
	switch {
	case intentErr == nil && !(intent.Enabled && intent.ExitNode.IsValid()) && wireGuardLink(&s):
		return s
	case intentErr == nil && !intent.Enabled:
		s.tunnel = "not set up (Tailscale disabled)"
		return s
	case intentErr == nil && !intent.ExitNode.IsValid():
		s.tunnel = "off (no exit node set)"
		return s
	}
	// The status without the peer list: this runs every watchEvery and
	// reads only this node's state and its exit node.
	st, tsErr := platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket)
	if intentErr != nil {
		// Not GL firmware: no setting says a tunnel is wanted, so go by
		// tailscaled, then by a WireGuard client. Without either there is
		// no tunnel to wait for or to report as down.
		switch {
		case !(tsErr == nil && st.Running() && len(st.ExitNode) > 0) && wireGuardLink(&s):
			return s
		case errors.Is(tsErr, os.ErrNotExist):
			s.tunnel = "not set up"
			return s
		case tsErr == nil && st.Running() && len(st.ExitNode) == 0:
			s.tunnel = "off (no exit node in use)"
			return s
		}
	}
	pol, perr := platform.ReadPolicy()
	switch {
	case tsErr != nil:
		s.tunnel = "down: tailscaled not answering"
	case !st.Running():
		s.tunnel = "down: tailscale " + st.State()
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

// wireGuardLink fills in the tunnel's state when a WireGuard client is
// turned on in the router's settings, and reports whether one is. "Up" is
// what the wireguard check passes on: a handshake with the peer all IPv4
// goes to, within the last three minutes.
func wireGuardLink(s *linkState) bool {
	clients, _ := platform.ReadVPNClients()
	for _, c := range clients {
		if c.Kind != platform.VPNWireGuard || !c.Enabled {
			continue
		}
		devices, _ := platform.ReadWireGuard()
		s.tunnel = "down: WireGuard interface missing"
		for _, d := range devices {
			if d.Name != c.Interface {
				continue
			}
			p, full := d.FullTunnel()
			switch {
			case !full:
				s.tunnel = "down: WireGuard peer does not route all traffic"
			case p.LastHandshake.IsZero() || time.Since(p.LastHandshake) > checks.WireGuardFresh:
				s.tunnel = "down: no WireGuard handshake"
			default:
				s.tunnel = "up via WireGuard (" + d.Name + ")"
			}
		}
		return true
	}
	return false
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
