package platform

// Linux policy routing, modeled well enough to answer one question without
// sending a packet: which rule and route would the kernel pick for a packet
// arriving on the LAN, with a given firewall mark? The rules and routes are
// read over netlink (policy_linux.go); the resolver and the message parser
// here have no build tag, so they are tested on every development platform.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
)

// RuleAction is what a matching rule does (FR_ACT_* in <linux/fib_rules.h>).
type RuleAction uint8

const (
	ActLookup      RuleAction = 1 // FR_ACT_TO_TBL
	ActGoto        RuleAction = 2 // FR_ACT_GOTO: not modeled, treated as no match
	ActNop         RuleAction = 3
	ActBlackhole   RuleAction = 6
	ActUnreachable RuleAction = 7
	ActProhibit    RuleAction = 8
)

// Rule is one `ip rule` entry.
type Rule struct {
	Priority uint32
	Action   RuleAction
	Table    uint32
	Invert   bool // "not": the selector's result is negated
	IIF      string
	HasMark  bool
	Mark     uint32
	Mask     uint32
	Src, Dst netip.Prefix // zero when the rule has no such selector
	// SuppressPrefixLen rejects a lookup result whose prefix length is
	// this or shorter ("suppress_prefixlength 0" ignores default routes).
	// -1 when unset.
	SuppressPrefixLen int
	// Unread is set when the rule also selects by something this model
	// does not read: output interface, IP protocol, ports, user, tunnel id,
	// tos or dscp, an l3mdev, or an interface group to suppress. Resolve
	// applies such a rule as if that part were absent, so a result that
	// went through one may be wrong for traffic the rule does not cover.
	Unread bool
}

// RouteType is the kind of route (RTN_* in <linux/rtnetlink.h>).
type RouteType uint8

const (
	RouteUnicast     RouteType = 1
	RouteLocal       RouteType = 2
	RouteBroadcast   RouteType = 3
	RouteBlackhole   RouteType = 6
	RouteUnreachable RouteType = 7
	RouteProhibit    RouteType = 8
	RouteThrow       RouteType = 9
)

// Route is one entry in one routing table.
type Route struct {
	Table   uint32
	Dst     netip.Prefix // 0.0.0.0/0 for a default route
	Type    RouteType
	Dev     string
	Gateway netip.Addr
	// Metric is the route's priority: of two routes to the same prefix in
	// one table, the kernel uses the one with the lower metric. GL
	// firmware keeps a blackhole default at metric 254 behind each VPN
	// client's own default route.
	Metric uint32
}

// Policy is a snapshot of the IPv4 rules and every table's routes.
type Policy struct {
	Rules  []Rule // sorted by priority
	Routes []Route
}

// Packet is what the resolver routes: where it came in and what it carries.
type Packet struct {
	IIF  string
	Mark uint32
	Src  netip.Addr
	Dst  netip.Addr
}

// Verdict is the rule and route the kernel would use.
type Verdict struct {
	Rule    Rule
	Route   Route // zero when a rule blocks the packet or nothing matched
	Blocked bool  // a blackhole/unreachable/prohibit rule or route
	NoRoute bool  // no rule produced a route: the kernel returns "unreachable"
}

// Dev is the egress interface, or "" when the packet does not leave.
func (v Verdict) Dev() string {
	if v.Blocked || v.NoRoute {
		return ""
	}
	return v.Route.Dev
}

func (v Verdict) String() string {
	rule := fmt.Sprintf("rule %d", v.Rule.Priority)
	switch {
	case v.NoRoute:
		return "no route"
	case v.Blocked && v.Route.Type != 0:
		return fmt.Sprintf("dropped (%s, %s route in table %d)", rule, routeTypeName(v.Route.Type), v.Route.Table)
	case v.Blocked:
		return "dropped (" + rule + " " + ruleActionName(v.Rule.Action) + ")"
	}
	return fmt.Sprintf("leaves via %s (%s, table %s)", v.Route.Dev, rule, tableName(v.Route.Table))
}

// Without returns a copy of the policy minus the rules drop selects and the
// routes of the given tables: the state after a daemon removes its own.
func (p Policy) Without(drop func(Rule) bool, tables ...uint32) Policy {
	var out Policy
	for _, r := range p.Rules {
		if !drop(r) {
			out.Rules = append(out.Rules, r)
		}
	}
	for _, rt := range p.Routes {
		keep := true
		for _, t := range tables {
			if rt.Table == t {
				keep = false
			}
		}
		if keep {
			out.Routes = append(out.Routes, rt)
		}
	}
	return out
}

// WithoutDevice returns a copy of the policy minus every route through one
// interface: the tables after that interface goes down or is removed.
func (p Policy) WithoutDevice(dev string) Policy {
	out := Policy{Rules: p.Rules}
	for _, rt := range p.Routes {
		if rt.Dev != dev {
			out.Routes = append(out.Routes, rt)
		}
	}
	return out
}

// Resolve walks the rules in priority order as fib_rules does.
func (p Policy) Resolve(pkt Packet) Verdict {
	for _, r := range p.Rules {
		if !r.matches(pkt) {
			continue
		}
		switch r.Action {
		case ActBlackhole, ActUnreachable, ActProhibit:
			return Verdict{Rule: r, Blocked: true}
		case ActLookup:
			rt, ok := p.lookup(r.Table, pkt.Dst)
			if !ok || rt.Type == RouteThrow {
				continue
			}
			if r.SuppressPrefixLen >= 0 && rt.Dst.Bits() <= r.SuppressPrefixLen {
				continue
			}
			blocked := rt.Type == RouteBlackhole || rt.Type == RouteUnreachable || rt.Type == RouteProhibit
			return Verdict{Rule: r, Route: rt, Blocked: blocked}
		}
	}
	return Verdict{NoRoute: true}
}

func (r Rule) matches(pkt Packet) bool {
	m := true
	if r.IIF != "" && r.IIF != pkt.IIF {
		m = false
	}
	if r.HasMark && pkt.Mark&r.Mask != r.Mark {
		m = false
	}
	if r.Src.IsValid() && !r.Src.Contains(pkt.Src) {
		m = false
	}
	if r.Dst.IsValid() && !r.Dst.Contains(pkt.Dst) {
		m = false
	}
	return m != r.Invert
}

// lookup finds the longest-prefix route for dst in one table, and of
// several to that prefix the one with the lowest metric.
func (p Policy) lookup(table uint32, dst netip.Addr) (Route, bool) {
	var best Route
	found := false
	for _, rt := range p.Routes {
		if rt.Table != table || !rt.Dst.Contains(dst) {
			continue
		}
		if !found || rt.Dst.Bits() > best.Dst.Bits() || (rt.Dst.Bits() == best.Dst.Bits() && rt.Metric < best.Metric) {
			best, found = rt, true
		}
	}
	return best, found
}

func tableName(t uint32) string {
	switch t {
	case 254:
		return "main"
	case 253:
		return "default"
	case 255:
		return "local"
	}
	return fmt.Sprint(t)
}

func routeTypeName(t RouteType) string {
	switch t {
	case RouteBlackhole:
		return "blackhole"
	case RouteUnreachable:
		return "unreachable"
	case RouteProhibit:
		return "prohibit"
	}
	return fmt.Sprint(t)
}

func ruleActionName(a RuleAction) string {
	switch a {
	case ActBlackhole:
		return "blackhole"
	case ActUnreachable:
		return "unreachable"
	case ActProhibit:
		return "prohibit"
	}
	return fmt.Sprint(a)
}

// ---- netlink message parsing -------------------------------------------

// Message types and attributes from <linux/rtnetlink.h> and
// <linux/fib_rules.h>. Values are part of the stable kernel ABI.
const (
	rtmNewRoute = 24
	rtmNewRule  = 32
	nlmsgDone   = 3
	nlmsgError  = 2

	fraDst             = 1
	fraSrc             = 2
	fraIIFName         = 3
	fraPriority        = 6
	fraFwmark          = 10
	fraSuppressPrefix  = 14
	fraTable           = 15
	fraFwmask          = 16
	fraTunID           = 12 // this and the eight below are only noticed (Rule.Unread)
	fraSuppressIfGroup = 13
	fraOIFName         = 17
	fraL3mdev          = 19
	fraUIDRange        = 20
	fraIPProto         = 22
	fraSportRange      = 23
	fraDportRange      = 24
	fraDSCP            = 25
	fibRuleInvert      = 0x2
	rtaDst             = 1
	rtaOIF             = 4
	rtaGateway         = 5
	rtaPriority        = 6
	rtaTable           = 15
	nlmsgHeaderLen     = 16
	fibRuleHeaderLen   = 12 // struct fib_rule_hdr, same size as struct rtmsg
	rtattrHeaderLen    = 4
	noSuppressPrefixes = 0xffffffff
)

// ParsePolicy decodes netlink dumps of IPv4 rules (RTM_GETRULE) and routes
// (RTM_GETROUTE). ifname maps an interface index to its name.
func ParsePolicy(rules, routes []byte, ifname func(int) string) (Policy, error) {
	var p Policy
	if err := eachMessage(rules, rtmNewRule, func(b []byte) error {
		r, err := parseRule(b)
		if err == nil {
			p.Rules = append(p.Rules, r)
		}
		return err
	}); err != nil {
		return Policy{}, err
	}
	if err := eachMessage(routes, rtmNewRoute, func(b []byte) error {
		rt, err := parseRoute(b, ifname)
		if err == nil {
			p.Routes = append(p.Routes, rt)
		}
		return err
	}); err != nil {
		return Policy{}, err
	}
	sort.SliceStable(p.Rules, func(i, j int) bool { return p.Rules[i].Priority < p.Rules[j].Priority })
	return p, nil
}

// eachMessage calls fn with the payload of every message of type want.
func eachMessage(b []byte, want uint16, fn func([]byte) error) error {
	for len(b) >= nlmsgHeaderLen {
		n := int(binary.NativeEndian.Uint32(b[0:4]))
		typ := binary.NativeEndian.Uint16(b[4:6])
		if n < nlmsgHeaderLen || n > len(b) {
			return fmt.Errorf("netlink: bad message length %d", n)
		}
		switch typ {
		case nlmsgDone:
			return nil
		case nlmsgError:
			return fmt.Errorf("netlink: kernel returned an error")
		case want:
			if err := fn(b[nlmsgHeaderLen:n]); err != nil {
				return err
			}
		}
		b = nextMessage(b, n)
	}
	return nil
}

// nextMessage drops the message of length n (already checked to be at most
// len(b)) and its padding. The last message may lack the padding, so the
// step never goes past the end.
func nextMessage(b []byte, n int) []byte {
	if a := align4(n); a < len(b) {
		return b[a:]
	}
	return nil
}

func align4(n int) int {
	if a := (n + 3) &^ 3; a <= 1<<30 {
		return a
	}
	return n
}

// attrs splits rtattr-encoded attributes.
func attrs(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(b) >= rtattrHeaderLen {
		n := int(binary.NativeEndian.Uint16(b[0:2]))
		typ := binary.NativeEndian.Uint16(b[2:4]) & 0x3fff // strip NLA_F_NESTED/NET_BYTEORDER
		if n < rtattrHeaderLen || n > len(b) {
			break
		}
		out[typ] = b[rtattrHeaderLen:n]
		if a := align4(n); a < len(b) {
			b = b[a:]
		} else {
			break
		}
	}
	return out
}

func u32(b []byte) (uint32, bool) {
	if len(b) < 4 {
		return 0, false
	}
	return binary.NativeEndian.Uint32(b), true
}

func prefixAttr(b []byte, bits uint8) netip.Prefix {
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(a.Unmap(), int(bits))
}

func parseRule(b []byte) (Rule, error) {
	if len(b) < fibRuleHeaderLen {
		return Rule{}, fmt.Errorf("netlink: short rule")
	}
	r := Rule{
		Table:             uint32(b[4]),
		Action:            RuleAction(b[7]),
		Invert:            binary.NativeEndian.Uint32(b[8:12])&fibRuleInvert != 0,
		SuppressPrefixLen: -1,
	}
	dstLen, srcLen := b[1], b[2]
	a := attrs(b[fibRuleHeaderLen:])
	if v, ok := u32(a[fraPriority]); ok {
		r.Priority = v
	}
	if v, ok := u32(a[fraTable]); ok {
		r.Table = v
	}
	if v, ok := a[fraIIFName]; ok {
		r.IIF = cString(v)
	}
	if v, ok := u32(a[fraFwmark]); ok {
		r.HasMark, r.Mark, r.Mask = true, v, 0xffffffff
	}
	if v, ok := u32(a[fraFwmask]); ok {
		r.HasMark, r.Mask = true, v
	}
	if v, ok := u32(a[fraSuppressPrefix]); ok && v != noSuppressPrefixes {
		r.SuppressPrefixLen = int(int32(v))
	}
	if v, ok := a[fraDst]; ok {
		r.Dst = prefixAttr(v, dstLen)
	}
	if v, ok := a[fraSrc]; ok {
		r.Src = prefixAttr(v, srcLen)
	}
	// The kernel sends each of these only when the rule sets it; b[3] is
	// the header's tos.
	r.Unread = b[3] != 0
	for _, typ := range []uint16{fraTunID, fraSuppressIfGroup, fraOIFName, fraL3mdev, fraUIDRange,
		fraIPProto, fraSportRange, fraDportRange, fraDSCP} {
		if _, ok := a[typ]; ok {
			r.Unread = true
		}
	}
	return r, nil
}

func parseRoute(b []byte, ifname func(int) string) (Route, error) {
	if len(b) < fibRuleHeaderLen {
		return Route{}, fmt.Errorf("netlink: short route")
	}
	rt := Route{Table: uint32(b[4]), Type: RouteType(b[7])}
	dstLen := b[1]
	a := attrs(b[fibRuleHeaderLen:])
	if v, ok := u32(a[rtaTable]); ok {
		rt.Table = v
	}
	rt.Dst = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	if v, ok := a[rtaDst]; ok {
		rt.Dst = prefixAttr(v, dstLen)
	}
	if v, ok := a[rtaGateway]; ok {
		if g, ok := netip.AddrFromSlice(v); ok {
			rt.Gateway = g.Unmap()
		}
	}
	if v, ok := u32(a[rtaOIF]); ok && ifname != nil {
		rt.Dev = ifname(int(v))
	}
	if v, ok := u32(a[rtaPriority]); ok {
		rt.Metric = v
	}
	return rt, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
