package checks

// leak-watch: did any LAN traffic leave outside the tunnel between runs?
//
// lan-leak looks at a few seconds of real traffic per run, every 15
// minutes. The moments that leak are short: GL restarts Tailscale on every
// WAN reconnect, and with the kill switch off LAN traffic uses the hotel
// link until it is back. serve listens to the kernel's new-connection
// events between runs (every flow, as it opens; nothing sent) and reads the
// connection table every few seconds as well, to catch up after a missed
// event and to see flows that were already open; this check reports what
// both saw. Flows are classified exactly as lan-leak does, including flows
// carried over from direct mode or an outage.
//
// A pass proves: the watcher watched since the last run, saw WAN-side flows
// (positive control, as lan-leak), and no LAN flow masqueraded to the WAN
// opened or moved.
//
// A pass does NOT prove: anything while the profile was direct (the watcher
// pauses; leaving via the WAN is the point), or, where the event feed is
// not available (no CAP_NET_ADMIN), anything between two table reads for a
// flow that started and ended in that gap.

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// LeakWatch accumulates connection table samples between runs. Safe for
// concurrent use: serve samples, the check takes.
type LeakWatch struct {
	mu      sync.Mutex
	prev    []platform.Flow
	primed  bool // prev holds a sample to compare with
	since   time.Time
	samples int
	events  int    // new connections judged as they opened
	paused  int    // samples not judged (see LeakSample.Pause)
	pause   string // the latest reason for not judging
	control bool
	leaks   map[string]leakSeen
}

type leakSeen struct {
	desc  string
	first time.Time
}

// LeakSample is one sample's input.
type LeakSample struct {
	Flows   []platform.Flow
	LANs    []LANSide
	WAN     []platform.LocalAddr
	Own     []netip.Addr          // the router's own addresses (OwnAddrs): its flows are not leaks
	Carried func(key string) bool // flows carried over from direct mode or an outage
	// Pause, when set, is why this sample is not judged (one of the Pause
	// reasons): leaving via the WAN is expected, or the intent is unknown.
	Pause string
	At    time.Time
}

// Reasons the watcher does not judge a sample.
const (
	PauseDirect   = "direct profile: LAN traffic is meant to leave via the WAN"
	PauseNoTunnel = "no tunnel configured: LAN traffic leaves via the WAN by design"
	PauseUnknown  = "the exit node setting could not be read, so nothing was judged"
	PauseSettling = "the exit node was being applied after a switch to home"
)

// Sample compares a new snapshot with the previous one and records LAN
// flows that moved while masqueraded to the WAN. It returns the leaks not
// seen before, for the journal.
func (w *LeakWatch) Sample(s LeakSample) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.since.IsZero() {
		w.since = s.At
	}
	prev, primed := w.prev, w.primed
	w.prev, w.primed = s.Flows, true
	if s.Pause != "" {
		w.paused++
		w.pause = s.Pause
		return nil
	}
	if !primed {
		return nil // the first sample only sets the baseline
	}
	w.samples++
	fr := ClassifyFlowsExcept(prev, s.Flows, s.LANs, s.WAN, s.Own, s.Carried)
	w.control = w.control || fr.Control
	if w.leaks == nil {
		w.leaks = map[string]leakSeen{}
	}
	var fresh []string
	for i, key := range fr.LeakKeys {
		if _, ok := w.leaks[key]; !ok {
			w.leaks[key] = leakSeen{desc: fr.Leaks[i], first: s.At}
			fresh = append(fresh, fr.Leaks[i])
		}
	}
	return fresh
}

// Observe judges connections as they open (the kernel's conntrack events):
// s.Flows are new flows only, each judged as moving, with the same
// classification as a sample. The baseline for samples is untouched, so
// events and table reads mix freely. It returns the leaks not seen before.
func (w *LeakWatch) Observe(s LeakSample) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.since.IsZero() {
		w.since = s.At
	}
	if s.Pause != "" {
		w.pause = s.Pause
		return nil
	}
	w.events += len(s.Flows)
	fr := ClassifyFlowsExcept(nil, s.Flows, s.LANs, s.WAN, s.Own, s.Carried)
	w.control = w.control || fr.Control
	if w.leaks == nil {
		w.leaks = map[string]leakSeen{}
	}
	var fresh []string
	for i, key := range fr.LeakKeys {
		if _, ok := w.leaks[key]; !ok {
			w.leaks[key] = leakSeen{desc: fr.Leaks[i], first: s.At}
			fresh = append(fresh, fr.Leaks[i])
		}
	}
	return fresh
}

// LeakSummary is what the watcher saw since the last Take.
type LeakSummary struct {
	Since           time.Time
	Samples, Paused int
	Events          int    // connections judged as they opened
	Pause           string // the latest reason for a pause
	Control         bool
	Leaks           []string // "192.168.8.20 > 198.51.100.10:443/tcp at 17:32:05"
}

// Take returns the summary since the last Take and starts a new window.
func (w *LeakWatch) Take(now time.Time) LeakSummary {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := LeakSummary{Since: w.since, Samples: w.samples, Events: w.events, Paused: w.paused, Pause: w.pause, Control: w.control}
	var all []leakSeen
	for _, l := range w.leaks {
		all = append(all, l)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].first.Before(all[j].first) })
	for _, l := range all {
		s.Leaks = append(s.Leaks, l.desc+" at "+l.first.Local().Format("15:04:05"))
	}
	w.since, w.samples, w.events, w.paused, w.pause, w.control, w.leaks = now, 0, 0, 0, "", false, nil
	return s
}

// LeakWatchCheck reports the watcher's window.
type LeakWatchCheck struct {
	Watch *LeakWatch
	Now   func() time.Time // time.Now when nil
	// V6Route reports whether the router has an IPv6 route to the internet:
	// the watcher judges IPv4 flows only, as lan-leak does.
	V6Route func() bool
}

func (LeakWatchCheck) Info() Info {
	return Info{ID: "leak-watch", Category: "egress", Scope: ScopeRouter}
}

func (c LeakWatchCheck) Run(context.Context) Outcome {
	const expected = "no LAN flow via the WAN between runs"
	if c.Watch == nil {
		return skipped("the watcher runs in transmog serve only")
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	s := c.Watch.Take(now())
	span := "since the last run"
	if !s.Since.IsZero() {
		span = "since " + s.Since.Local().Format("15:04")
	}
	seen := fmt.Sprintf("%d samples", s.Samples)
	if s.Events > 0 {
		seen = fmt.Sprintf("%d new connections and %d samples", s.Events, s.Samples)
	}
	switch {
	case len(s.Leaks) > 0:
		return Outcome{Status: Fail, Value: fmt.Sprintf("%d flows via WAN between runs", len(s.Leaks)), Expected: expected,
			Detail: joinDetail(fmt.Sprintf("LAN traffic left outside the tunnel %s (%s): %s", span, seen, summarize(s.Leaks, 6)),
				"usually while Tailscale restarted after a WAN reconnect with the kill switch off; the journal shows when it started")}
	case s.Samples == 0 && s.Paused > 0:
		return skipped("paused " + span + ": " + orDefault(s.Pause, PauseDirect))
	case s.Samples == 0:
		return skipped("the watcher has not sampled yet (the service just started)")
	case !s.Control:
		return Outcome{Status: Warn, Value: "inconclusive", Expected: expected,
			Detail: fmt.Sprintf("%s %s, but none showed a flow from the WAN address, so it is not proven that WAN flows are visible", seen, span)}
	}
	detail := fmt.Sprintf("%s %s, no LAN flow masqueraded to the WAN opened or moved", seen, span)
	if s.Paused > 0 {
		detail = joinDetail(detail, fmt.Sprintf("paused for %d samples (%s)", s.Paused, orDefault(s.Pause, PauseDirect)))
	}
	if c.V6Route != nil && c.V6Route() {
		return Outcome{Status: Warn, Value: "0 IPv4 leaks in " + seen, Expected: expected,
			Detail: joinDetail(detail, "the router has an IPv6 route, and LAN IPv6 flows are not watched here (egress-ipv6 checks where IPv6 exits)")}
	}
	return Outcome{Status: Pass, Value: "0 leaks in " + seen, Expected: expected, Detail: detail}
}

// LeakLine is the journal line for flows first seen leaving via the WAN.
func LeakLine(descs []string) string {
	return "LAN traffic left via the WAN: " + summarize(descs, 5)
}
