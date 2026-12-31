package checks

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

var (
	wanIP    = netip.MustParseAddr("172.20.10.2")
	lanHost  = netip.MustParseAddr("192.168.8.20")
	farHost  = netip.MustParseAddr("198.51.100.10")
	hotelBox = netip.MustParseAddr("172.20.10.9")
)

func leakNetwork() Network {
	n := routerNetwork()
	n.Gateway = platform.Gateway{IP: netip.MustParseAddr("172.20.10.1"), Interface: "apclix0"}
	return n
}

func flow(src, dst netip.Addr, dport uint16, replyDst netip.Addr, packets uint64) platform.Flow {
	return platform.Flow{Proto: "tcp", OrigSrc: src, OrigDst: dst, OrigSport: 50000, OrigDport: dport,
		ReplySrc: dst, ReplyDst: replyDst, Packets: packets, HasCounters: true}
}

var tsFlow = platform.Flow{Proto: "udp", OrigSrc: wanIP, OrigDst: farHost, OrigSport: 41641, OrigDport: 41641, ReplyDst: wanIP}

func runLeak(before, after []platform.Flow) Outcome {
	snaps := [][]platform.Flow{before, after}
	return LanLeak{
		Expect: ExpectedProfile{Profile: config.ProfileHome},
		Net:    leakNetwork(),
		ReadConntrack: func() ([]platform.Flow, error) {
			s := snaps[0]
			snaps = snaps[1:]
			return s, nil
		},
	}.Run(context.Background())
}

func TestLanLeakTunnelOnly(t *testing.T) {
	tunnel := flow(lanHost, farHost, 443, lanHost, 10)
	moved := tunnel
	moved.Packets = 20
	o := runLeak([]platform.Flow{tsFlow, tunnel}, []platform.Flow{tsFlow, moved})
	if o.Status != Pass || o.Value != "0 of 1 flows via WAN" {
		t.Fatalf("got %+v", o)
	}
}

func TestLanLeakActiveWANFlowFails(t *testing.T) {
	leak := flow(lanHost, farHost, 443, wanIP, 10)
	moved := leak
	moved.Packets = 12
	o := runLeak([]platform.Flow{tsFlow, leak}, []platform.Flow{tsFlow, moved})
	if o.Status != Fail || !strings.Contains(o.Detail, "192.168.8.20 > 198.51.100.10:443/tcp") {
		t.Fatalf("got %+v", o)
	}
}

// The router's own probes, sent from its LAN address, leave via the WAN
// when the tunnel is down; they are not a LAN device's traffic.
func TestLanLeakRouterOwnFlowIsNotALeak(t *testing.T) {
	probe := flow(routerIP, farHost, 443, wanIP, 10)
	moved := probe
	moved.Packets = 12
	tunnel := flow(lanHost, farHost, 443, lanHost, 10)
	tmoved := tunnel
	tmoved.Packets = 20
	o := runLeak([]platform.Flow{tsFlow, probe, tunnel}, []platform.Flow{tsFlow, moved, tmoved})
	if o.Status != Pass || o.Value != "0 of 1 flows via WAN" {
		t.Fatalf("got %+v", o)
	}
	if fr := ClassifyFlows(nil, []platform.Flow{moved}, LANInterfaces(leakNetwork()), WANAddrs(leakNetwork())); len(fr.Leaks) != 1 {
		t.Fatalf("without the router's addresses the probe should count: %+v", fr)
	}
}

func TestLanLeakIdleWANFlowIsNotALeak(t *testing.T) {
	// Left over from direct mode: masqueraded, but no packets since.
	old := flow(lanHost, farHost, 443, wanIP, 10)
	tunnel := flow(lanHost, farHost, 8443, lanHost, 1)
	o := runLeak([]platform.Flow{tsFlow, old}, []platform.Flow{tsFlow, old, tunnel})
	if o.Status != Pass || !strings.Contains(o.Detail, "1 idle flows via the WAN") {
		t.Fatalf("got %+v", o)
	}
}

// A connection opened in direct mode keeps its WAN masquerade after the
// switch to home; recorded at the switch, it is carried over, not a leak.
// A new masqueraded flow alongside it still fails.
func TestLanLeakCarriedOverFromDirect(t *testing.T) {
	call := flow(lanHost, farHost, 3478, wanIP, 10)
	moved := call
	moved.Packets = 40
	carried := &FlowSet{}
	carried.Replace([]string{call.Key()})
	run := func(before, after []platform.Flow) Outcome {
		snaps := [][]platform.Flow{before, after}
		return LanLeak{Expect: ExpectedProfile{Profile: config.ProfileHome}, Net: leakNetwork(), Carried: carried,
			ReadConntrack: func() ([]platform.Flow, error) { s := snaps[0]; snaps = snaps[1:]; return s, nil }}.Run(context.Background())
	}
	if o := run([]platform.Flow{tsFlow, call}, []platform.Flow{tsFlow, moved}); o.Status != Warn || o.Value != "1 carried over" {
		t.Fatalf("carried: %+v", o)
	}
	fresh := flow(lanHost, farHost, 443, wanIP, 5)
	if o := run([]platform.Flow{tsFlow, call}, []platform.Flow{tsFlow, moved, fresh}); o.Status != Fail {
		t.Fatalf("a new leak beside it: %+v", o)
	}
}

// With an IPv6 route, a clean IPv4 table is not the whole story.
func TestLanLeakIPv6RouteIsNoted(t *testing.T) {
	tunnel := flow(lanHost, farHost, 443, lanHost, 10)
	moved := tunnel
	moved.Packets = 20
	snaps := [][]platform.Flow{{tsFlow, tunnel}, {tsFlow, moved}}
	o := LanLeak{Expect: ExpectedProfile{Profile: config.ProfileHome}, Net: leakNetwork(), V6Route: func() bool { return true },
		ReadConntrack: func() ([]platform.Flow, error) { s := snaps[0]; snaps = snaps[1:]; return s, nil }}.Run(context.Background())
	if o.Status != Warn || !strings.Contains(o.Detail, "LAN IPv6 flows are not inspected") {
		t.Fatalf("got %+v", o)
	}
}

func TestLanLeakHotelSubnetWarns(t *testing.T) {
	portal := flow(lanHost, hotelBox, 80, wanIP, 3)
	o := runLeak([]platform.Flow{tsFlow}, []platform.Flow{tsFlow, portal})
	if o.Status != Warn || o.Value != "1 to the hotel LAN" {
		t.Fatalf("got %+v", o)
	}
}

func TestLanLeakNeedsPositiveControl(t *testing.T) {
	tunnel := flow(lanHost, farHost, 443, lanHost, 1)
	if o := runLeak(nil, []platform.Flow{tunnel}); o.Status != Warn || o.Value != "inconclusive" {
		t.Fatalf("got %+v", o)
	}
}

func TestLanLeakIdleLANSkips(t *testing.T) {
	if o := runLeak([]platform.Flow{tsFlow}, []platform.Flow{tsFlow}); o.Status != Skip {
		t.Fatalf("got %+v", o)
	}
}

func TestLanLeakUnreadable(t *testing.T) {
	o := LanLeak{Expect: ExpectedProfile{Profile: config.ProfileHome}, Net: leakNetwork(),
		ReadConntrack: func() ([]platform.Flow, error) { return nil, errors.New("permission denied") }}.Run(context.Background())
	if o.Status != Warn {
		t.Fatalf("got %+v", o)
	}
}

// An offloaded flow's counters stand still while its packets move (the
// parser clears HasCounters for it): a download leaking through the WAN
// must not be read as an idle leftover.
func TestLanLeakOffloadedWANFlowFails(t *testing.T) {
	idle := flow(lanHost, farHost, 443, wanIP, 10)
	if o := runLeak([]platform.Flow{tsFlow, idle}, []platform.Flow{tsFlow, idle}); o.Status == Fail {
		t.Fatalf("control: a counted flow that did not move is idle, got %+v", o)
	}
	offloaded := idle
	offloaded.HasCounters = false
	o := runLeak([]platform.Flow{tsFlow, offloaded}, []platform.Flow{tsFlow, offloaded})
	if o.Status != Fail || o.Value != "1 of 1 flows via WAN" {
		t.Fatalf("got %+v", o)
	}
}
