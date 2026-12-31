package platform

import (
	"net/netip"
	"strings"
	"testing"
)

// Lines in the shape GL fw 4.8.1 prints (addresses changed).
const conntrackFixture = `ipv4     2 tcp      6 7439 ESTABLISHED src=192.168.8.20 dst=198.51.100.10 sport=56972 dport=443 packets=64 bytes=8240 src=198.51.100.10 dst=192.168.8.20 sport=443 dport=56972 packets=76 bytes=8506 [ASSURED] mark=0 zone=0 use=2
ipv4     2 udp      17 34 src=192.168.8.20 dst=192.168.8.1 sport=64359 dport=53 packets=1 bytes=85 src=192.168.8.1 dst=192.168.8.20 sport=3053 dport=64359 packets=1 bytes=213 mark=32768 zone=0 use=2
ipv4     2 udp      17 170 src=172.20.10.2 dst=203.0.113.9 sport=41641 dport=41641 src=203.0.113.9 dst=172.20.10.2 sport=41641 dport=41641 [ASSURED] mark=0 zone=0 use=2
ipv4     2 icmp     1 29 src=192.168.8.20 dst=198.51.100.7 type=8 code=0 id=5 packets=1 bytes=84 src=198.51.100.7 dst=172.20.10.2 type=0 code=0 id=5 packets=1 bytes=84 mark=0 zone=0 use=2
garbage line
`

func TestParseConntrack(t *testing.T) {
	flows, err := ParseConntrack(strings.NewReader(conntrackFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 4 {
		t.Fatalf("got %d flows", len(flows))
	}
	tcp := flows[0]
	if tcp.Proto != "tcp" || tcp.OrigSrc != netip.MustParseAddr("192.168.8.20") || tcp.OrigDport != 443 ||
		tcp.ReplyDst != netip.MustParseAddr("192.168.8.20") || tcp.Packets != 140 || !tcp.HasCounters {
		t.Errorf("tcp: %+v", tcp)
	}
	if flows[1].Mark != 0x8000 {
		t.Errorf("mark: %+v", flows[1])
	}
	if ts := flows[2]; ts.HasCounters || ts.OrigSport != 41641 {
		t.Errorf("no-counter flow: %+v", ts)
	}
	if icmp := flows[3]; icmp.ReplyDst != netip.MustParseAddr("172.20.10.2") {
		t.Errorf("icmp masqueraded reply: %+v", icmp)
	}
	if flows[0].Key() != "tcp 192.168.8.20:56972>198.51.100.10:443" {
		t.Errorf("key: %s", flows[0].Key())
	}
}

// A flow in the kernel's flow table keeps its conntrack entry, but its
// packets no longer pass the counters: they must not be read as "idle".
func TestParseConntrackOffloadedFlowHasNoCounters(t *testing.T) {
	const line = "ipv4     2 tcp      6 src=192.168.8.20 dst=198.51.100.10 sport=56972 dport=443 packets=6 bytes=900 " +
		"src=198.51.100.10 dst=10.20.0.7 sport=443 dport=56972 packets=5 bytes=800 %s mark=0 zone=0 use=3\n"
	for flag, counters := range map[string]bool{"[OFFLOAD]": false, "[HW_OFFLOAD]": false, "[ASSURED]": true} {
		flows, err := ParseConntrack(strings.NewReader(strings.Replace(line, "%s", flag, 1)))
		if err != nil || len(flows) != 1 {
			t.Fatalf("%s: %v %+v", flag, err, flows)
		}
		if f := flows[0]; f.HasCounters != counters || f.Packets != 11 || f.ReplyDst != netip.MustParseAddr("10.20.0.7") {
			t.Errorf("%s: %+v", flag, f)
		}
	}
}
