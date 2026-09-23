package platform

// Parsers for Linux's /proc/net text tables. They have no build tag so their
// fixture tests run on every development platform, not only on Linux.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	rtfUp      = 0x1 // RTF_UP from <linux/route.h>
	rtfGateway = 0x2 // RTF_GATEWAY
	arpDone    = 0x2 // ATF_COM: entry is complete
)

// parseProcRoute parses /proc/net/route. Columns (tab separated):
// Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT.
// Addresses are the raw 32-bit value printed as hex in host byte order.
func parseProcRoute(r io.Reader) (Gateway, error) {
	best := Gateway{}
	bestMetric := uint64(1<<63 - 1)

	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		metric, err2 := strconv.ParseUint(f[6], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if f[1] != "00000000" || f[7] != "00000000" || flags&(rtfUp|rtfGateway) != rtfUp|rtfGateway {
			continue
		}
		gw, err := hexToAddr(f[2])
		if err != nil {
			continue
		}
		if metric < bestMetric {
			best, bestMetric = Gateway{IP: gw, Interface: f[0]}, metric
		}
	}
	if err := sc.Err(); err != nil {
		return Gateway{}, fmt.Errorf("parse routing table: %w", err)
	}
	if !best.IP.IsValid() {
		return Gateway{}, ErrNoDefaultRoute
	}
	return best, nil
}

// parseProcARP parses /proc/net/arp. Columns (space padded):
// IP address, HW type, Flags, HW address, Mask, Device.
func parseProcARP(r io.Reader, ip netip.Addr) (net.HardwareAddr, error) {
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[0] != ip.String() {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&arpDone == 0 {
			continue
		}
		mac, err := net.ParseMAC(f[3])
		if err != nil {
			return nil, fmt.Errorf("parse MAC %q: %w", f[3], err)
		}
		return mac, nil
	}
	return nil, sc.Err()
}

// hexToAddr converts a /proc/net/route address field to an IPv4 address.
// The kernel prints the in-memory (network order) value as a host-order
// integer, so writing it back in native order restores the original bytes.
func hexToAddr(s string) (netip.Addr, error) {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return netip.Addr{}, err
	}
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], uint32(v))
	return netip.AddrFrom4(b), nil
}
