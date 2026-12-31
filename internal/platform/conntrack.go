package platform

// A reader for /proc/net/nf_conntrack, the kernel's table of tracked
// connections. Each entry holds the original tuple (as the LAN client sent
// it) and the reply tuple (as the far end answers). When a flow is
// masqueraded out of an interface, the reply is addressed to that
// interface's address, which is how a leak through the WAN shows itself.
// No build tag: the parser is tested on every development platform.

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// procConntrack is readable by root only.
const procConntrack = "/proc/net/nf_conntrack"

// Flow is one tracked connection.
type Flow struct {
	Proto              string // "tcp", "udp", "icmp", ...
	OrigSrc, OrigDst   netip.Addr
	OrigSport          uint16
	OrigDport          uint16
	ReplySrc, ReplyDst netip.Addr
	// Packets counts both directions. HasCounters is false when connection
	// accounting (nf_conntrack_acct) is off, and for a flow handed to the
	// kernel's flow table ([OFFLOAD], [HW_OFFLOAD]): its packets bypass the
	// counters while it is there, and it is only there while packets move.
	Packets     uint64
	HasCounters bool
	Mark        uint32
}

// Key identifies a flow across snapshots.
func (f Flow) Key() string {
	return fmt.Sprintf("%s %s:%d>%s:%d", f.Proto, f.OrigSrc, f.OrigSport, f.OrigDst, f.OrigDport)
}

// ReadConntrack snapshots the connection table.
func ReadConntrack() ([]Flow, error) {
	f, err := os.Open(procConntrack)
	if err != nil {
		return nil, fmt.Errorf("read connection table: %w", err)
	}
	defer f.Close()
	return ParseConntrack(f)
}

// ParseConntrack parses nf_conntrack lines, e.g.
//
//	ipv4 2 tcp 6 7439 ESTABLISHED src=192.168.8.20 dst=198.51.100.10 sport=56972 dport=443
//	packets=64 bytes=8240 src=198.51.100.10 dst=192.168.8.20 sport=443 dport=56972
//	packets=76 bytes=8506 [ASSURED] mark=0 zone=0 use=2
//
// (one line in the file). Lines that do not parse are skipped.
func ParseConntrack(r io.Reader) ([]Flow, error) {
	var out []Flow
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		// Clone: a substring would keep the whole line alive for as long as
		// the flow is held, about three times what the flow itself needs.
		fl := Flow{Proto: strings.Clone(fields[2])}
		var srcs, dsts, sports, dports int
		ok, offloaded := true, false
		for _, fld := range fields[3:] {
			k, v, found := strings.Cut(fld, "=")
			if !found {
				offloaded = offloaded || fld == "[OFFLOAD]" || fld == "[HW_OFFLOAD]"
				continue
			}
			switch k {
			case "src", "dst":
				a, err := netip.ParseAddr(v)
				if err != nil {
					ok = false
					break
				}
				if k == "src" {
					if srcs == 0 {
						fl.OrigSrc = a
					} else {
						fl.ReplySrc = a
					}
					srcs++
				} else {
					if dsts == 0 {
						fl.OrigDst = a
					} else {
						fl.ReplyDst = a
					}
					dsts++
				}
			case "sport", "dport":
				n, _ := strconv.ParseUint(v, 10, 16)
				if k == "sport" {
					if sports == 0 {
						fl.OrigSport = uint16(n)
					}
					sports++
				} else {
					if dports == 0 {
						fl.OrigDport = uint16(n)
					}
					dports++
				}
			case "packets":
				n, _ := strconv.ParseUint(v, 10, 64)
				fl.Packets += n
				fl.HasCounters = true
			case "mark":
				n, _ := strconv.ParseUint(v, 10, 32)
				fl.Mark = uint32(n)
			}
		}
		if offloaded {
			fl.HasCounters = false
		}
		if ok && srcs == 2 && dsts == 2 {
			out = append(out, fl)
		}
	}
	return out, sc.Err()
}
