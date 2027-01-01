package platform

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

var (
	anyRoute = netip.MustParsePrefix("0.0.0.0/0")
	public   = netip.MustParseAddr("9.9.9.9")
	lanHost  = netip.MustParseAddr("192.168.8.20")
)

func lookup(prio, table uint32) Rule {
	return Rule{Priority: prio, Action: ActLookup, Table: table, SuppressPrefixLen: -1}
}

func marked(r Rule, mark, mask uint32, invert bool) Rule {
	r.HasMark, r.Mark, r.Mask, r.Invert = true, mark, mask, invert
	return r
}

// glPolicy is the router's IPv4 policy with the exit node on, as seen on
// GL firmware 4.8.1 (`ip rule`, tables main and 52; addresses changed).
func glPolicy() Policy {
	toLAN := lookup(0, 254)
	toLAN.Dst = netip.MustParsePrefix("192.168.8.0/24")
	toWAN := lookup(0, 254)
	toWAN.Dst = netip.MustParsePrefix("172.20.10.0/28")
	suppress := lookup(800, 9910)
	suppress.SuppressPrefixLen = 0
	lanBlackhole := Rule{Priority: 9920, Action: ActBlackhole, IIF: "br-lan", SuppressPrefixLen: -1}
	return Policy{
		Rules: []Rule{
			lookup(0, 255), toLAN, toWAN,
			suppress,
			marked(lookup(5210, 254), 0x80000, 0xff0000, false),
			marked(lookup(5230, 253), 0x80000, 0xff0000, false),
			marked(Rule{Priority: 5250, Action: ActUnreachable, SuppressPrefixLen: -1}, 0x80000, 0xff0000, false),
			marked(lookup(5269, 254), 0x80000, 0x80000, false),
			lookup(5270, 52),
			marked(lookup(6000, 254), 0x8000, 0xf000, false),
			marked(lookup(9000, 254), 0, 0xf000, true),
			marked(Rule{Priority: 9910, Action: ActBlackhole, SuppressPrefixLen: -1}, 0, 0xf000, true),
			lanBlackhole,
			lookup(32766, 254), lookup(32767, 253),
		},
		Routes: []Route{
			{Table: 254, Dst: anyRoute, Type: RouteUnicast, Dev: "apclix0", Gateway: netip.MustParseAddr("172.20.10.1")},
			{Table: 254, Dst: netip.MustParsePrefix("192.168.8.0/24"), Type: RouteUnicast, Dev: "br-lan"},
			{Table: 52, Dst: anyRoute, Type: RouteUnicast, Dev: "tailscale0"},
			{Table: 52, Dst: netip.MustParsePrefix("192.168.8.0/24"), Type: RouteThrow},
		},
	}
}

func isTailscaleRule(r Rule) bool { return r.Priority >= 5200 && r.Priority < 5300 }

func TestResolveRouterWithTunnel(t *testing.T) {
	p := glPolicy()
	for _, mark := range []uint32{0, 0x8000} {
		v := p.Resolve(Packet{IIF: "br-lan", Mark: mark, Src: lanHost, Dst: public})
		if v.Dev() != "tailscale0" || v.Rule.Priority != 5270 {
			t.Errorf("mark %#x: got %s", mark, v)
		}
	}
	// The LAN itself stays local (priority-0 rule, and table 52 throws it).
	if v := p.Resolve(Packet{IIF: "br-lan", Src: lanHost, Dst: netip.MustParseAddr("192.168.8.20")}); v.Dev() != "br-lan" {
		t.Errorf("LAN destination: got %s", v)
	}
}

func TestResolveRouterWithoutTunnel(t *testing.T) {
	p := glPolicy().Without(isTailscaleRule, 52)

	// Unmarked LAN traffic falls to the br-lan blackhole: fail-closed.
	v := p.Resolve(Packet{IIF: "br-lan", Src: lanHost, Dst: public})
	if !v.Blocked || v.Rule.Priority != 9920 {
		t.Errorf("unmarked: got %s", v)
	}
	// GL's policy mark (0x8000) is sent to main by rule 6000: it leaks.
	v = p.Resolve(Packet{IIF: "br-lan", Mark: 0x8000, Src: lanHost, Dst: public})
	if v.Dev() != "apclix0" || v.Rule.Priority != 6000 {
		t.Errorf("marked: got %s", v)
	}
	if !strings.Contains(v.String(), "leaves via apclix0 (rule 6000, table main)") {
		t.Errorf("string: %s", v)
	}
}

func TestResolveNoRoute(t *testing.T) {
	v := Policy{Rules: []Rule{lookup(1, 100)}}.Resolve(Packet{Dst: public})
	if !v.NoRoute || v.Dev() != "" {
		t.Fatalf("got %+v", v)
	}
}

// Taking an interface down removes its routes from every table and leaves
// the rest, so what stands behind a tunnel's route shows.
func TestWithoutDevice(t *testing.T) {
	any := netip.MustParsePrefix("0.0.0.0/0")
	p := Policy{
		Rules: []Rule{{Priority: 32766, Action: ActLookup, Table: 254, SuppressPrefixLen: -1}},
		Routes: []Route{
			{Table: 254, Dst: any, Type: RouteUnicast, Dev: "wg0"},
			{Table: 254, Dst: any, Type: RouteUnicast, Dev: "eth1", Metric: 10},
			{Table: 1001, Dst: any, Type: RouteUnicast, Dev: "wg0"},
		},
	}
	pkt := Packet{IIF: "br-lan", Src: netip.MustParseAddr("192.168.8.2"), Dst: netip.MustParseAddr("1.1.1.1")}
	if got := p.Resolve(pkt).Dev(); got != "wg0" {
		t.Fatalf("now: %q", got)
	}
	down := p.WithoutDevice("wg0")
	if got := down.Resolve(pkt).Dev(); got != "eth1" || len(down.Routes) != 1 || len(p.Routes) != 3 {
		t.Errorf("without wg0: %q, %d routes left, original has %d", got, len(down.Routes), len(p.Routes))
	}
}

// ---- netlink encoding for the parser test -----------------------------

func nlAttr(typ uint16, val []byte) []byte {
	b := make([]byte, 4, 4+len(val)+3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(4+len(val)))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func nlU32(v uint32) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}

func nlMsg(typ uint16, payload []byte) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[0:4], uint32(16+len(payload)))
	binary.NativeEndian.PutUint16(b[4:6], typ)
	return append(b, payload...)
}

func TestParsePolicy(t *testing.T) {
	// "5210: from all fwmark 0x80000/0xff0000 lookup main"
	hdr := []byte{2, 0, 0, 0, 254, 0, 0, byte(ActLookup), 0, 0, 0, 0}
	r1 := append(append(append([]byte{}, hdr...), nlAttr(fraPriority, nlU32(5210))...),
		append(nlAttr(fraFwmark, nlU32(0x80000)), nlAttr(fraFwmask, nlU32(0xff0000))...)...)
	// "9000: not from all fwmark 0/0xf000 lookup main"
	hdr2 := []byte{2, 0, 0, 0, 254, 0, 0, byte(ActLookup), fibRuleInvert, 0, 0, 0}
	r2 := append(append(append([]byte{}, hdr2...), nlAttr(fraPriority, nlU32(9000))...),
		append(nlAttr(fraFwmark, nlU32(0)), nlAttr(fraFwmask, nlU32(0xf000))...)...)
	// "9920: from all iif br-lan blackhole"
	hdr3 := []byte{2, 0, 0, 0, 0, 0, 0, byte(ActBlackhole), 0, 0, 0, 0}
	r3 := append(append(append([]byte{}, hdr3...), nlAttr(fraPriority, nlU32(9920))...), nlAttr(fraIIFName, []byte("br-lan\x00"))...)
	// "0: from all to 192.168.8.0/24 lookup main"
	hdr4 := []byte{2, 24, 0, 0, 254, 0, 0, byte(ActLookup), 0, 0, 0, 0}
	r4 := append(append([]byte{}, hdr4...), nlAttr(fraDst, []byte{192, 168, 8, 0})...)
	rules := append(append(append(append(nlMsg(rtmNewRule, r2), nlMsg(rtmNewRule, r1)...), nlMsg(rtmNewRule, r3)...), nlMsg(rtmNewRule, r4)...), nlMsg(nlmsgDone, nil)...)

	// "default dev tailscale0 table 52" (table > 255 goes in RTA_TABLE)
	rhdr := []byte{2, 0, 0, 0, 252, 0, 0, byte(RouteUnicast), 0, 0, 0, 0}
	rt := append(append(append([]byte{}, rhdr...), nlAttr(rtaTable, nlU32(52))...), nlAttr(rtaOIF, nlU32(7))...)
	routes := append(nlMsg(rtmNewRoute, rt), nlMsg(nlmsgDone, nil)...)

	p, err := ParsePolicy(rules, routes, func(i int) string {
		if i == 7 {
			return "tailscale0"
		}
		return "?"
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 4 {
		t.Fatalf("got %d rules", len(p.Rules))
	}
	if r := p.Rules[0]; r.Priority != 0 || r.Dst != netip.MustParsePrefix("192.168.8.0/24") {
		t.Errorf("rule 0 (sorted first): %+v", r)
	}
	if r := p.Rules[1]; r.Priority != 5210 || !r.HasMark || r.Mark != 0x80000 || r.Mask != 0xff0000 || r.Table != 254 {
		t.Errorf("rule 5210: %+v", r)
	}
	if r := p.Rules[2]; !r.Invert || r.Mask != 0xf000 {
		t.Errorf("rule 9000: %+v", r)
	}
	if r := p.Rules[3]; r.Action != ActBlackhole || r.IIF != "br-lan" {
		t.Errorf("rule 9920: %+v", r)
	}
	if len(p.Routes) != 1 || p.Routes[0].Table != 52 || p.Routes[0].Dev != "tailscale0" || p.Routes[0].Dst.Bits() != 0 {
		t.Errorf("routes: %+v", p.Routes)
	}
	for _, r := range p.Rules {
		if r.Unread {
			t.Errorf("rule %d has only selectors the model reads: %+v", r.Priority, r)
		}
	}

	if _, err := ParsePolicy(nlMsg(nlmsgError, []byte{0, 0, 0, 0}), nil, nil); err == nil {
		t.Error("an error message must fail the parse")
	}
}

// A rule that also selects by something the model does not read is
// marked, so a result that depends on it is not reported as certain.
func TestParseRuleMarksUnreadSelectors(t *testing.T) {
	hdr := []byte{2, 0, 0, 0, 254, 0, 0, byte(ActLookup), 0, 0, 0, 0}
	rule := func(extra ...[]byte) Rule {
		b := append(append([]byte{}, hdr...), nlAttr(fraPriority, nlU32(100))...)
		for _, e := range extra {
			b = append(b, e...)
		}
		r, err := parseRule(b)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if rule(nlAttr(fraFwmark, nlU32(1)), nlAttr(fraSuppressPrefix, nlU32(noSuppressPrefixes))).Unread {
		t.Error("a mark rule with the kernel's always-present suppress attribute is fully read")
	}
	for name, attr := range map[string][]byte{
		"ipproto udp":    nlAttr(fraIPProto, []byte{17}),
		"oif":            nlAttr(fraOIFName, []byte("eth1\x00")),
		"dport range":    nlAttr(fraDportRange, []byte{0, 53, 0, 53}),
		"sport range":    nlAttr(fraSportRange, []byte{0, 53, 0, 53}),
		"uid range":      nlAttr(fraUIDRange, append(nlU32(0), nlU32(0)...)),
		"l3mdev":         nlAttr(fraL3mdev, []byte{1}),
		"tunnel id":      nlAttr(fraTunID, make([]byte, 8)),
		"dscp":           nlAttr(fraDSCP, []byte{8}),
		"suppress group": nlAttr(fraSuppressIfGroup, nlU32(1)),
	} {
		if !rule(attr).Unread {
			t.Errorf("%s: not marked", name)
		}
	}
	tos := append([]byte{}, hdr...)
	tos[3] = 0x10
	if r, _ := parseRule(tos); !r.Unread {
		t.Error("tos: not marked")
	}
}

// Of two routes to the same prefix in one table, the lower metric wins,
// whatever order the kernel lists them in: GL firmware keeps a blackhole
// default at metric 254 behind each VPN client's default route.
func TestResolvePrefersLowerMetric(t *testing.T) {
	any := netip.MustParsePrefix("0.0.0.0/0")
	hole := Route{Table: 1001, Dst: any, Type: RouteBlackhole, Metric: 254}
	tunnel := Route{Table: 1001, Dst: any, Type: RouteUnicast, Dev: "wgclient1"}
	rule := Rule{Priority: 6000, Action: ActLookup, Table: 1001, SuppressPrefixLen: -1}
	pkt := Packet{IIF: "br-lan", Dst: netip.MustParseAddr("9.9.9.9")}
	for _, routes := range [][]Route{{hole, tunnel}, {tunnel, hole}} {
		if v := (Policy{Rules: []Rule{rule}, Routes: routes}).Resolve(pkt); v.Dev() != "wgclient1" {
			t.Errorf("routes %+v: got %s", routes, v)
		}
	}
	if v := (Policy{Rules: []Rule{rule}, Routes: []Route{hole}}).Resolve(pkt); !v.Blocked {
		t.Errorf("with the tunnel's route gone the blackhole holds: got %s", v)
	}
}

func TestParseRouteMetric(t *testing.T) {
	// "blackhole default table 1001 metric 254"
	hdr := []byte{2, 0, 0, 0, 252, 0, 0, byte(RouteBlackhole), 0, 0, 0, 0}
	rt := append(append(append([]byte{}, hdr...), nlAttr(rtaTable, nlU32(1001))...), nlAttr(rtaPriority, nlU32(254))...)
	p, err := ParsePolicy(nil, append(nlMsg(rtmNewRoute, rt), nlMsg(nlmsgDone, nil)...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Routes) != 1 || p.Routes[0].Metric != 254 || p.Routes[0].Table != 1001 || p.Routes[0].Type != RouteBlackhole {
		t.Errorf("got %+v", p.Routes)
	}
}
