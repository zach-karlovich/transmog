package platform

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// nlattr encodes one netlink attribute (padded to 4 bytes); nest marks it
// NLA_F_NESTED as the kernel does.
func nlattr(typ uint16, nest bool, val ...[]byte) []byte {
	var body []byte
	for _, v := range val {
		body = append(body, v...)
	}
	if nest {
		typ |= 0x8000
	}
	b := make([]byte, 4, 4+len(body)+3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(4+len(body)))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	b = append(b, body...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func be16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func be32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func be64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }

// tuple builds a CTA_TUPLE_* nest for src>dst over proto with ports.
func tuple(typ uint16, src, dst netip.Addr, proto byte, sport, dport uint16) []byte {
	var ip []byte
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		ip = nlattr(ctaTupleIP, true, nlattr(ctaIPv4Src, false, s[:]), nlattr(ctaIPv4Dst, false, d[:]))
	} else {
		s, d := src.As16(), dst.As16()
		ip = nlattr(ctaTupleIP, true, nlattr(ctaIPv6Src, false, s[:]), nlattr(ctaIPv6Dst, false, d[:]))
	}
	protoNest := nlattr(ctaTupleProto, true, nlattr(ctaProtoNum, false, []byte{proto}))
	if proto == 6 || proto == 17 {
		protoNest = nlattr(ctaTupleProto, true, nlattr(ctaProtoNum, false, []byte{proto}),
			nlattr(ctaProtoSrcPort, false, be16(sport)), nlattr(ctaProtoDstPort, false, be16(dport)))
	}
	return nlattr(typ, true, ip, protoNest)
}

// nlmsg wraps a payload in a netlink header of the given type.
func nlmsg(typ uint16, family byte, attrs ...[]byte) []byte {
	payload := []byte{family, 0, 0, 0} // nfgenmsg
	for _, a := range attrs {
		payload = append(payload, a...)
	}
	b := make([]byte, 16, 16+len(payload))
	binary.NativeEndian.PutUint32(b[0:4], uint32(16+len(payload)))
	binary.NativeEndian.PutUint16(b[4:6], typ)
	b = append(b, payload...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

var (
	ctLAN   = netip.MustParseAddr("192.168.8.20")
	ctFar   = netip.MustParseAddr("198.51.100.10")
	ctWAN   = netip.MustParseAddr("10.20.0.5")
	ctLAN6  = netip.MustParseAddr("fd7a:115c:a1e0::20")
	ctFar6  = netip.MustParseAddr("2001:db8::10")
	ctDelet = uint16(nfnlSubsysCtnetlink<<8 | 2) // IPCTNL_MSG_CT_DELETE
)

func TestParseConntrackEvents(t *testing.T) {
	// A LAN client's TCP flow masqueraded out of the WAN address, with
	// accounting on: the reply comes back to the WAN address.
	nat := nlmsg(ctEventNew, 2,
		tuple(ctaTupleOrig, ctLAN, ctFar, 6, 56972, 443),
		tuple(ctaTupleReply, ctFar, ctWAN, 6, 443, 56972),
		nlattr(ctaMark, false, be32(0x8000)),
		nlattr(ctaCountersOrig, true, nlattr(ctaCountersPackets, false, be64(1)), nlattr(2, false, be64(60))),
		nlattr(ctaCountersReply, true, nlattr(ctaCountersPackets, false, be64(0)), nlattr(2, false, be64(0))))
	// UDP without a reply tuple or counters (accounting off): the reply
	// mirrors the original.
	plain := nlmsg(ctEventNew, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 17, 50000, 53))
	// ICMP has no ports; IPv6 addresses are 16 bytes.
	ping6 := nlmsg(ctEventNew, 10, tuple(ctaTupleOrig, ctLAN6, ctFar6, 58, 0, 0), tuple(ctaTupleReply, ctFar6, ctLAN6, 58, 0, 0))
	// A delete event in the same datagram is not a new flow.
	gone := nlmsg(ctDelet, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 6, 1, 2))
	// 32-bit counters, as older kernels send.
	c32 := nlmsg(ctEventNew, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 6, 7, 8),
		nlattr(ctaCountersOrig, true, nlattr(ctaCounters32Packets, false, be32(3))))

	var datagram []byte
	for _, m := range [][]byte{nat, plain, gone, ping6, c32} {
		datagram = append(datagram, m...)
	}
	flows, err := ParseConntrackEvents(datagram)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 4 {
		t.Fatalf("got %d flows: %+v", len(flows), flows)
	}
	f := flows[0]
	if f.Proto != "tcp" || f.OrigSrc != ctLAN || f.OrigDst != ctFar || f.OrigSport != 56972 || f.OrigDport != 443 ||
		f.ReplySrc != ctFar || f.ReplyDst != ctWAN || f.Mark != 0x8000 || !f.HasCounters || f.Packets != 1 {
		t.Errorf("nat flow: %+v", f)
	}
	if f.Key() != "tcp 192.168.8.20:56972>198.51.100.10:443" {
		t.Errorf("key differs from the table's: %q", f.Key())
	}
	if f = flows[1]; f.Proto != "udp" || f.OrigDport != 53 || f.ReplySrc != ctFar || f.ReplyDst != ctLAN || f.HasCounters {
		t.Errorf("plain flow: %+v", f)
	}
	if f = flows[2]; f.Proto != "icmpv6" || f.OrigSrc != ctLAN6 || f.OrigDst != ctFar6 || f.OrigSport != 0 || f.ReplyDst != ctLAN6 {
		t.Errorf("ping6 flow: %+v", f)
	}
	if f = flows[3]; !f.HasCounters || f.Packets != 3 {
		t.Errorf("32-bit counters: %+v", f)
	}

	// A flow from an event and the same flow from the table share a key,
	// so the watcher's carried-over list and leak list line up.
	table, err := ParseConntrack(strings.NewReader("ipv4 2 tcp 6 7439 ESTABLISHED src=192.168.8.20 dst=198.51.100.10 sport=56972 dport=443 packets=64 bytes=8240 src=198.51.100.10 dst=10.20.0.5 sport=443 dport=56972 packets=76 bytes=8506 [ASSURED] mark=32768 zone=0 use=2\n"))
	if err != nil || len(table) != 1 || table[0].Key() != flows[0].Key() || table[0].ReplyDst != flows[0].ReplyDst {
		t.Errorf("table flow %+v %v does not match the event", table, err)
	}

	// Damaged input: a short header is an error, a message without a
	// tuple is skipped, an empty datagram is nothing.
	if _, err := ParseConntrackEvents([]byte{40, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Error("a length past the end was accepted")
	}
	if flows, err := ParseConntrackEvents(nlmsg(ctEventNew, 2, nlattr(ctaMark, false, be32(1)))); err != nil || len(flows) != 0 {
		t.Errorf("no tuple: %+v %v", flows, err)
	}
	if flows, err := ParseConntrackEvents(nil); err != nil || len(flows) != 0 {
		t.Errorf("empty: %+v %v", flows, err)
	}
}

// Damaged or truncated datagrams never panic: every prefix of a good
// datagram, and a last message whose length is unaligned and runs exactly
// to the end of the buffer (the kernel pads, but a parser must not trust
// it). The flows before the damage still come back.
func TestParseConntrackEventsDamaged(t *testing.T) {
	good := append(nlmsg(ctEventNew, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 6, 1000, 443)),
		nlmsg(ctEventNew, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 17, 1001, 53))...)
	for i := 0; i <= len(good); i++ {
		flows, err := ParseConntrackEvents(good[:i])
		if err != nil && !errors.Is(err, ErrConntrackMalformed) {
			t.Errorf("prefix %d: unexpected error %v", i, err)
		}
		if len(flows) > 2 {
			t.Errorf("prefix %d: %d flows", i, len(flows))
		}
		_ = eachMessage(good[:i], ctEventNew, func([]byte) error { return nil })
	}

	first := nlmsg(ctEventNew, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 6, 1000, 443))
	for _, extra := range []int{1, 2, 3, 5} {
		// A second message of 16+extra bytes, its length field saying so,
		// with no padding after it.
		last := make([]byte, nlmsgHeaderLen+extra)
		binary.NativeEndian.PutUint32(last[0:4], uint32(len(last)))
		binary.NativeEndian.PutUint16(last[4:6], ctDelet)
		b := append(append([]byte{}, first...), last...)
		flows, err := ParseConntrackEvents(b)
		if err != nil || len(flows) != 1 {
			t.Errorf("unaligned last message (+%d): %d flows, %v", extra, len(flows), err)
		}
		calls := 0
		if err := eachMessage(b, ctDelet, func([]byte) error { calls++; return nil }); err != nil || calls != 1 {
			t.Errorf("eachMessage, unaligned last message (+%d): %d calls, %v", extra, calls, err)
		}
	}

	// A length past the end keeps the flows before it.
	bad := append(append([]byte{}, first...), 40, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if flows, err := ParseConntrackEvents(bad); !errors.Is(err, ErrConntrackMalformed) || len(flows) != 1 {
		t.Errorf("length past the end: %d flows, %v", len(flows), err)
	}
}

// Every protocol the kernel tracks gets the name /proc/net/nf_conntrack
// prints, so event and table keys match.
func TestProtoName(t *testing.T) {
	for n, want := range map[byte]string{1: "icmp", 6: "tcp", 17: "udp", 33: "dccp", 47: "gre", 58: "icmpv6", 132: "sctp", 136: "udplite", 41: "unknown", 0: "unknown", 255: "unknown"} {
		if got := protoName(n); got != want {
			t.Errorf("protocol %d: %q, want %q", n, got, want)
		}
	}
	gre := nlmsg(ctEventNew, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 47, 0, 0))
	flows, err := ParseConntrackEvents(gre)
	if err != nil || len(flows) != 1 {
		t.Fatalf("gre: %+v %v", flows, err)
	}
	table, err := ParseConntrack(strings.NewReader("ipv4 2 gre 47 179 src=192.168.8.20 dst=198.51.100.10 srckey=0x0 dstkey=0x0 src=198.51.100.10 dst=10.20.0.5 srckey=0x0 dstkey=0x0 mark=0 zone=0 use=2\n"))
	if err != nil || len(table) != 1 || table[0].Key() != flows[0].Key() {
		t.Errorf("gre table flow %+v %v does not match the event %q", table, err, flows[0].Key())
	}
}

func FuzzParseConntrackEvents(f *testing.F) {
	f.Add(nlmsg(ctEventNew, 2, tuple(ctaTupleOrig, ctLAN, ctFar, 6, 1000, 443)))
	f.Add([]byte{17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseConntrackEvents(b)
		_ = eachMessage(b, ctEventNew, func([]byte) error { return nil })
	})
}
