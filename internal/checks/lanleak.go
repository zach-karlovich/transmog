package checks

// lan-leak: is any LAN device's traffic leaving through the hotel right now?
//
// fail-closed reasons about the rules; this check looks at real traffic. It
// takes two snapshots of the router's connection table a few seconds apart
// and keeps the LAN flows whose packet counters moved, so connections left
// over from before (for example from direct mode) do not count. A flow that
// was masqueraded out of the WAN has its reply addressed to the WAN address;
// one carried by the tunnel does not. Read-only; nothing is sent.
//
// A pass proves: during the window, no active LAN flow left via the WAN, and
// the table does show WAN-side flows (positive control: a flow from the WAN
// address itself, normally tailscaled's WireGuard or relay connection).
//
// A pass does NOT prove: anything about the moments outside the window, or
// about devices that were idle. With no active LAN flow the check skips.
// Only the uplink that holds the default route is watched: with two uplinks
// at once (Wi-Fi and tethering, say), a flow leaving by the other one is
// not seen here or by leak-watch.

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// LanLeak watches the connection table for LAN flows leaving via the WAN.
type LanLeak struct {
	Expect ExpectedProfile
	Net    Network
	Window time.Duration // time between the two snapshots
	// ReadConntrack is platform.ReadConntrack in production.
	ReadConntrack func() ([]platform.Flow, error)
	// Carried holds flows opened in direct mode, recorded when the router
	// switched to home (nil: none). See FlowSet.
	Carried *FlowSet
	// V6Route reports whether the router has an IPv6 route to the internet.
	// LAN IPv6 is not masqueraded, so this check cannot see it leave; with a
	// route, a pass says so. Nil: assume none.
	V6Route func() bool
}

// FlowSet is a set of flow keys, safe for concurrent use.
//
// Connection tracking keeps a flow's NAT from its first packet. A call or
// download started in direct mode keeps its WAN masquerade after the switch
// to home, and conntrack still shows it that way while it lives, though its
// packets now follow the tunnel's routes. serve records those flows at the
// moment of the switch, and lan-leak reports them as carried over from
// direct mode instead of as leaks. Nothing is flushed or cut.
type FlowSet struct {
	mu   sync.Mutex
	keys map[string]bool
}

// Replace makes the set hold exactly keys.
func (s *FlowSet) Replace(keys []string) {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	s.mu.Lock()
	s.keys = m
	s.mu.Unlock()
}

// Add puts keys in the set.
func (s *FlowSet) Add(keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = map[string]bool{}
	}
	for _, k := range keys {
		s.keys[k] = true
	}
}

// Has reports whether key is in the set; a nil set has nothing.
func (s *FlowSet) Has(key string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys[key]
}

// Len is the number of keys.
func (s *FlowSet) Len() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.keys)
}

func (LanLeak) Info() Info {
	return Info{ID: "lan-leak", Category: "egress", Scope: ScopeRouter}
}

func (c LanLeak) Run(ctx context.Context) Outcome {
	const expected = "no active LAN flow via the WAN"
	switch c.Expect.Profile {
	case config.ProfileDirect:
		return skipped("direct profile: LAN traffic is meant to leave via the WAN")
	case config.ProfileUnset:
		return skipped("no expected profile")
	}
	lans := LANInterfaces(c.Net)
	wanIf := c.Net.Gateway.Interface
	wan := WANAddrs(c.Net)
	if len(lans) == 0 || c.Net.GatewayErr != nil || len(wan) == 0 {
		return Outcome{Status: Warn, Value: "WAN or LAN unknown", Expected: expected,
			Detail: "cannot tell the LAN from the WAN (no default route or no LAN bridge)"}
	}

	before, err := c.ReadConntrack()
	if err != nil {
		return Outcome{Status: Warn, Value: "table unreadable", Expected: expected, Detail: err.Error()}
	}
	select {
	case <-ctx.Done():
		return Outcome{Status: Warn, Value: "interrupted", Expected: expected, Detail: "run deadline reached during the window"}
	case <-time.After(c.Window):
	}
	after, err := c.ReadConntrack()
	if err != nil {
		return Outcome{Status: Warn, Value: "table unreadable", Expected: expected, Detail: err.Error()}
	}

	fr := ClassifyFlowsExcept(before, after, lans, wan, OwnAddrs(c.Net), c.Carried.Has)
	active, leaks, local, stale, control, counters := fr.Active, len(fr.Leaks), len(fr.Local), fr.Stale, fr.Control, fr.Counters
	leakList, localList := fr.Leaks, fr.Local

	var notes []string
	if stale > 0 {
		notes = append(notes, fmt.Sprintf("%d idle flows via the WAN from before (no packets during the window)", stale))
	}
	if !counters && active > 0 {
		notes = append(notes, "connection accounting is off, so idle flows count as active")
	}
	window := fmt.Sprintf("%.0fs window", c.Window.Seconds())
	switch {
	case leaks > 0:
		return Outcome{Status: Fail, Value: fmt.Sprintf("%d of %d flows via WAN", leaks, active), Expected: expected,
			Detail: strings.Join(append([]string{"LAN traffic leaving outside the tunnel: " + summarize(leakList, 5)}, notes...), "; ")}
	case !control:
		return Outcome{Status: Warn, Value: "inconclusive", Expected: expected,
			Detail: strings.Join(append([]string{"no flow from the WAN address in the table, so it is not proven that WAN flows are visible"}, notes...), "; ")}
	case fr.Carried > 0:
		return Outcome{Status: Warn, Value: fmt.Sprintf("%d carried over", fr.Carried), Expected: expected,
			Detail: strings.Join(append([]string{fmt.Sprintf(
				"%d connections opened in direct mode or while the tunnel was down are still active and keep their WAN address in the connection table; "+
					"new connections go through the tunnel, and these end on their own (or restart the app to reconnect through home)", fr.Carried)}, notes...), "; ")}
	case active == 0:
		return skipped("no active LAN flow in the " + window + "; nothing to judge")
	case local > 0:
		return Outcome{Status: Warn, Value: fmt.Sprintf("%d to the hotel LAN", local), Expected: expected,
			Detail: strings.Join(append([]string{"LAN devices talked directly to the WAN's own subnet (allowed for captive portals): " + summarize(localList, 5)}, notes...), "; ")}
	}
	detail := strings.Join(append([]string{fmt.Sprintf("%d active LAN flows in the %s, none masqueraded to the WAN (%s)", active, window, wanIf)}, notes...), "; ")
	if c.V6Route != nil && c.V6Route() {
		return Outcome{Status: Warn, Value: fmt.Sprintf("0 of %d IPv4 flows via WAN", active), Expected: expected,
			Detail: joinDetail(detail, "the router has an IPv6 route, and LAN IPv6 flows are not inspected here (egress-ipv6 checks where IPv6 exits)")}
	}
	return Outcome{Status: Pass, Value: fmt.Sprintf("0 of %d flows via WAN", active), Expected: expected, Detail: detail}
}

// summarize lists up to n distinct items, sorted, with a count of the rest.
func summarize(items []string, n int) string {
	seen := map[string]bool{}
	var uniq []string
	for _, it := range items {
		if !seen[it] {
			seen[it] = true
			uniq = append(uniq, it)
		}
	}
	sort.Strings(uniq)
	if len(uniq) <= n {
		return strings.Join(uniq, ", ")
	}
	return strings.Join(uniq[:n], ", ") + fmt.Sprintf(" and %d more", len(uniq)-n)
}

// FlowReport classifies the LAN flows that moved between two snapshots.
type FlowReport struct {
	Active   int      // LAN flows with packets between the snapshots
	Leaks    []string // active flows masqueraded out the WAN
	LeakKeys []string // their flow keys (platform.Flow.Key)
	Carried  int      // active WAN-masqueraded flows opened in direct mode
	Local    []string // active flows to the WAN's own subnet
	Stale    int      // WAN-masqueraded flows with no packets between them
	Control  bool     // a flow from the WAN address itself was present
	Counters bool     // packet counters were available
}

// WANAddrs lists the IPv4 addresses on the default route's interface.
func WANAddrs(n Network) []platform.LocalAddr {
	var wan []platform.LocalAddr
	for _, l := range n.Locals {
		if l.Interface == n.Gateway.Interface && l.Addr.Is4() {
			wan = append(wan, l)
		}
	}
	return wan
}

// OwnAddrs lists the router's own addresses: every address on its
// interfaces, and the LAN address it is known by.
func OwnAddrs(n Network) []netip.Addr {
	var own []netip.Addr
	for _, l := range n.Locals {
		own = append(own, l.Addr)
	}
	if n.RouterAddr.IsValid() {
		own = append(own, n.RouterAddr)
	}
	return own
}

// ClassifyFlows compares two connection table snapshots.
func ClassifyFlows(before, after []platform.Flow, lans []LANSide, wan []platform.LocalAddr) FlowReport {
	return ClassifyFlowsExcept(before, after, lans, wan, nil, nil)
}

// ClassifyFlowsExcept is ClassifyFlows with flows opened in direct mode
// (carried reports true for their keys) counted apart, not as leaks, and
// flows from the router's own addresses (own) left out: a probe the router
// itself sends from its LAN address is not a LAN device's traffic.
func ClassifyFlowsExcept(before, after []platform.Flow, lans []LANSide, wan []platform.LocalAddr, own []netip.Addr, carried func(key string) bool) FlowReport {
	prev := map[string]uint64{}
	for _, f := range before {
		prev[f.Key()] = f.Packets
	}
	isOwn := func(a netip.Addr) bool {
		for _, o := range own {
			if o == a {
				return true
			}
		}
		return false
	}
	isWAN := func(a netip.Addr) bool {
		for _, w := range wan {
			if w.Addr == a {
				return true
			}
		}
		return false
	}
	inLAN := func(a netip.Addr) bool {
		for _, l := range lans {
			if l.Prefix.Contains(a) {
				return true
			}
		}
		return false
	}
	inWANSubnet := func(a netip.Addr) bool {
		for _, w := range wan {
			if w.Prefix.Contains(a) {
				return true
			}
		}
		return false
	}

	var r FlowReport
	for _, f := range after {
		if isWAN(f.OrigSrc) {
			r.Control = true
		}
		if !inLAN(f.OrigSrc) || inLAN(f.OrigDst) || isOwn(f.OrigSrc) {
			continue
		}
		r.Counters = r.Counters || f.HasCounters
		old, seen := prev[f.Key()]
		moving := !f.HasCounters || !seen || f.Packets > old
		viaWAN := isWAN(f.ReplyDst)
		switch {
		case !moving:
			if viaWAN {
				r.Stale++
			}
			continue
		case viaWAN && inWANSubnet(f.OrigDst):
			r.Local = append(r.Local, f.OrigSrc.String()+" > "+f.OrigDst.String())
		case viaWAN && carried != nil && carried(f.Key()):
			r.Carried++
			continue
		case viaWAN:
			r.Leaks = append(r.Leaks, fmt.Sprintf("%s > %s:%d/%s", f.OrigSrc, f.OrigDst, f.OrigDport, f.Proto))
			r.LeakKeys = append(r.LeakKeys, f.Key())
		}
		r.Active++
	}
	return r
}
