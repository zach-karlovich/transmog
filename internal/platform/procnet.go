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

// mainRoute is one line of /proc/net/route: a route in the main table.
type mainRoute struct {
	Iface   string
	Dst     netip.Prefix
	Gateway netip.Addr // zero for a route without one
	Metric  uint64
}

// parseProcRoutes parses /proc/net/route. Columns (tab separated):
// Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT.
// Addresses are the raw 32-bit value printed as hex in host byte order.
// Routes that are not up, and lines that do not parse, are left out.
func parseProcRoutes(r io.Reader) ([]mainRoute, error) {
	var out []mainRoute
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		metric, err2 := strconv.ParseUint(f[6], 10, 64)
		dst, err3 := hexToAddr(f[1])
		mask, err4 := hexToAddr(f[7])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || flags&rtfUp == 0 {
			continue
		}
		m := mask.As4()
		ones, bits := net.IPMask(m[:]).Size()
		if bits == 0 {
			continue // not a contiguous mask
		}
		rt := mainRoute{Iface: f[0], Dst: netip.PrefixFrom(dst, ones), Metric: metric}
		if flags&rtfGateway != 0 {
			if rt.Gateway, err1 = hexToAddr(f[2]); err1 != nil {
				continue
			}
		}
		out = append(out, rt)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse routing table: %w", err)
	}
	return out, nil
}

// parseProcRoute returns the default route with a gateway and the lowest
// metric.
func parseProcRoute(r io.Reader) (Gateway, error) {
	routes, err := parseProcRoutes(r)
	if err != nil {
		return Gateway{}, err
	}
	return defaultGateway(routes)
}

func defaultGateway(routes []mainRoute) (Gateway, error) {
	best := Gateway{}
	bestMetric := uint64(1<<63 - 1)
	for _, rt := range routes {
		if rt.Dst.Bits() == 0 && rt.Gateway.IsValid() && rt.Metric < bestMetric {
			best, bestMetric = Gateway{IP: rt.Gateway, Interface: rt.Iface}, rt.Metric
		}
	}
	if !best.IP.IsValid() {
		return Gateway{}, ErrNoDefaultRoute
	}
	return best, nil
}

// gatewayTo returns the gateway of the most specific route to dst that
// has one and does not leave through the interface named skip.
func gatewayTo(routes []mainRoute, dst netip.Addr, skip string) (Gateway, bool) {
	var best mainRoute
	found := false
	for _, rt := range routes {
		if !rt.Gateway.IsValid() || rt.Iface == skip || !rt.Dst.Contains(dst) {
			continue
		}
		if !found || rt.Dst.Bits() > best.Dst.Bits() || (rt.Dst.Bits() == best.Dst.Bits() && rt.Metric < best.Metric) {
			best, found = rt, true
		}
	}
	return Gateway{IP: best.Gateway, Interface: best.Iface}, found
}

// tunnelUplink finds the uplink behind a WireGuard interface that holds the
// main table's default route: the gateway of the route to the endpoint of
// its full-tunnel peer.
func tunnelUplink(routes []mainRoute, devices []WGDevice) (Gateway, bool) {
	for _, d := range devices {
		p, ok := d.FullTunnel()
		if !ok || !p.Endpoint.Addr().Is4() {
			continue
		}
		holds := false
		for _, rt := range routes {
			if rt.Iface == d.Name && rt.Dst.Bits() == 0 {
				holds = true
			}
		}
		if !holds {
			continue
		}
		if gw, ok := gatewayTo(routes, p.Endpoint.Addr(), d.Name); ok {
			return gw, true
		}
	}
	return Gateway{}, false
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
