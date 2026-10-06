package platform

// Conntrack events: the kernel announces every connection it starts
// tracking over nfnetlink (the NFNLGRP_CONNTRACK_NEW multicast group), the
// same feed `conntrack -E` prints. leak-watch listens to it on the router so
// a flow that opens and closes between two reads of /proc/net/nf_conntrack
// is still seen. The parser has no build tag and is tested everywhere; the
// socket is Linux only (ctevents_linux.go).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// ErrConntrackMalformed means a datagram did not parse in full. The flows
// before the damage are still returned, and the subscription is still good.
var ErrConntrackMalformed = errors.New("conntrack events: malformed message")

// nfnetlink conntrack constants (linux/netfilter/nfnetlink.h and
// nfnetlink_conntrack.h).
const (
	nfnlSubsysCtnetlink = 1
	ipctnlMsgCtNew      = 0
	ctEventNew          = nfnlSubsysCtnetlink<<8 | ipctnlMsgCtNew
	nfgenmsgLen         = 4 // family, version, res_id

	ctaTupleOrig     = 1
	ctaTupleReply    = 2
	ctaMark          = 8
	ctaCountersOrig  = 9
	ctaCountersReply = 10

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3

	ctaCountersPackets   = 1
	ctaCounters32Packets = 3
)

// ParseConntrackEvents decodes one datagram from the conntrack event
// socket, which may carry several messages, and returns a Flow for each
// new connection in it. Other message kinds and messages that do not parse
// are skipped. A damaged datagram returns the flows before the damage with
// an error wrapping ErrConntrackMalformed.
func ParseConntrackEvents(b []byte) ([]Flow, error) {
	var out []Flow
	for len(b) >= nlmsgHeaderLen {
		n := int(binary.NativeEndian.Uint32(b[0:4]))
		typ := binary.NativeEndian.Uint16(b[4:6])
		if n < nlmsgHeaderLen || n > len(b) {
			return out, fmt.Errorf("%w: bad length %d", ErrConntrackMalformed, n)
		}
		if typ == ctEventNew {
			if f, ok := parseConntrackEvent(b[nlmsgHeaderLen:n]); ok {
				out = append(out, f)
			}
		}
		b = nextMessage(b, n)
	}
	return out, nil
}

// parseConntrackEvent decodes the payload of one IPCTNL_MSG_CT_NEW message:
// nfgenmsg, then the original and reply tuples (each nested: addresses,
// then protocol and ports), the mark and the counters when accounting is
// on.
func parseConntrackEvent(b []byte) (Flow, bool) {
	if len(b) < nfgenmsgLen {
		return Flow{}, false
	}
	a := attrs(b[nfgenmsgLen:])
	orig, ok := a[ctaTupleOrig]
	if !ok {
		return Flow{}, false
	}
	var f Flow
	src, dst, proto, sport, dport, ok := parseTuple(orig)
	if !ok {
		return Flow{}, false
	}
	f.OrigSrc, f.OrigDst, f.Proto, f.OrigSport, f.OrigDport = src, dst, proto, sport, dport
	if reply, ok := a[ctaTupleReply]; ok {
		if rs, rd, _, _, _, ok := parseTuple(reply); ok {
			f.ReplySrc, f.ReplyDst = rs, rd
		}
	}
	if !f.ReplySrc.IsValid() {
		// Not NATed: the reply tuple mirrors the original.
		f.ReplySrc, f.ReplyDst = f.OrigDst, f.OrigSrc
	}
	if v, ok := a[ctaMark]; ok && len(v) == 4 {
		f.Mark = binary.BigEndian.Uint32(v)
	}
	for _, key := range []uint16{ctaCountersOrig, ctaCountersReply} {
		c, ok := a[key]
		if !ok {
			continue
		}
		ca := attrs(c)
		if v, ok := ca[ctaCountersPackets]; ok && len(v) == 8 {
			f.Packets += binary.BigEndian.Uint64(v)
			f.HasCounters = true
		} else if v, ok := ca[ctaCounters32Packets]; ok && len(v) == 4 {
			f.Packets += uint64(binary.BigEndian.Uint32(v))
			f.HasCounters = true
		}
	}
	return f, true
}

// parseTuple decodes a CTA_TUPLE_* nest: addresses and the protocol with
// its ports (ICMP has none).
func parseTuple(b []byte) (src, dst netip.Addr, proto string, sport, dport uint16, ok bool) {
	t := attrs(b)
	ip, found := t[ctaTupleIP]
	if !found {
		return
	}
	ipa := attrs(ip)
	if v, has := ipa[ctaIPv4Src]; has && len(v) == 4 {
		src = netip.AddrFrom4([4]byte(v))
		dst, _ = netip.AddrFromSlice(ipa[ctaIPv4Dst])
	} else if v, has := ipa[ctaIPv6Src]; has && len(v) == 16 {
		src = netip.AddrFrom16([16]byte(v))
		dst, _ = netip.AddrFromSlice(ipa[ctaIPv6Dst])
	}
	if !src.IsValid() || !dst.IsValid() {
		return
	}
	pr, found := t[ctaTupleProto]
	if !found {
		return
	}
	pa := attrs(pr)
	num, has := pa[ctaProtoNum]
	if !has || len(num) < 1 {
		return
	}
	proto = protoName(num[0])
	if v, has := pa[ctaProtoSrcPort]; has && len(v) == 2 {
		sport = binary.BigEndian.Uint16(v)
	}
	if v, has := pa[ctaProtoDstPort]; has && len(v) == 2 {
		dport = binary.BigEndian.Uint16(v)
	}
	ok = true
	return
}

// protoName matches the names /proc/net/nf_conntrack uses, so a flow from
// an event and the same flow from the table share a Key. The kernel tracks
// any other protocol with its generic tracker, which the table calls
// "unknown".
func protoName(n byte) string {
	switch n {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 33:
		return "dccp"
	case 47:
		return "gre"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	case 136:
		return "udplite"
	}
	return "unknown"
}
