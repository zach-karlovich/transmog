package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A real /proc/net/route from an OpenWrt-style router with a WAN default and
// a lower-priority tailscale default.
const procRouteFixture = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
tailscale0	00000000	00000000	0001	0	0	0	00000000	0	0	0
wan	00000000	0101A8C0	0003	0	0	20	00000000	0	0	0
eth9	00000000	0200000A	0003	0	0	10	00000000	0	0	0
br-lan	0008A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
down	00000000	0300000A	0002	0	0	1	00000000	0	0	0
`

func TestParseProcRoute(t *testing.T) {
	gw, err := parseProcRoute(strings.NewReader(procRouteFixture))
	if err != nil {
		t.Fatal(err)
	}
	// eth9 (metric 10) beats wan (20); tailscale0 has no gateway flag; "down"
	// lacks RTF_UP.
	if gw.IP != netip.MustParseAddr("10.0.0.2") || gw.Interface != "eth9" {
		t.Fatalf("got %+v", gw)
	}
}

func TestParseProcRouteNoDefault(t *testing.T) {
	onlyLAN := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"br-lan\t0008A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
	if _, err := parseProcRoute(strings.NewReader(onlyLAN)); !errors.Is(err, ErrNoDefaultRoute) {
		t.Fatalf("got %v", err)
	}
}

const procARPFixture = `IP address       HW type     Flags       HW address            Mask     Device
192.168.8.1      0x1         0x2         94:83:c4:01:02:03     *        wlan0
192.168.8.7      0x1         0x0         00:00:00:00:00:00     *        wlan0
`

func TestParseProcARP(t *testing.T) {
	mac, err := parseProcARP(strings.NewReader(procARPFixture), netip.MustParseAddr("192.168.8.1"))
	if err != nil || mac.String() != "94:83:c4:01:02:03" {
		t.Fatalf("got %v %v", mac, err)
	}
	// Incomplete entries (flags 0x0) are ignored.
	mac, err = parseProcARP(strings.NewReader(procARPFixture), netip.MustParseAddr("192.168.8.7"))
	if err != nil || mac != nil {
		t.Fatalf("incomplete entry: got %v %v", mac, err)
	}
}

func TestInterfaceOf(t *testing.T) {
	locals := []LocalAddr{
		{Interface: "en0", Addr: netip.MustParseAddr("192.168.8.20")},
		{Interface: "utun4", Addr: netip.MustParseAddr("100.90.1.2")},
	}
	if got := InterfaceOf(netip.MustParseAddr("100.90.1.2"), locals); got != "utun4" {
		t.Fatalf("got %q", got)
	}
	if got := InterfaceOf(netip.MustParseAddr("10.0.0.1"), locals); got != "" {
		t.Fatalf("got %q", got)
	}
}

// Live smoke tests against the host's own network stack.

func TestLiveSourceAddrLoopback(t *testing.T) {
	src, err := SourceAddr(netip.MustParseAddr("127.0.0.1"))
	if err != nil || !src.IsLoopback() {
		t.Fatalf("got %v %v", src, err)
	}
}

func TestLiveLocalAddrsIncludesLoopback(t *testing.T) {
	locals, err := LocalAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range locals {
		if l.Addr.IsLoopback() {
			if !l.Prefix.Contains(l.Addr) {
				t.Fatalf("prefix %v does not contain %v", l.Prefix, l.Addr)
			}
			return
		}
	}
	t.Fatalf("no loopback address in %v", locals)
}

func TestLiveDefaultGateway(t *testing.T) {
	gw, err := DefaultGateway()
	if errors.Is(err, ErrNoDefaultRoute) {
		t.Skip("host has no default route")
	}
	if err != nil || !gw.IP.Is4() {
		t.Fatalf("got %+v %v", gw, err)
	}
}

// TCP fallback semantics: a refused port still proves the host answered.
func TestTCPPingCountsRefusedAsReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()
	ln.Close()
	if _, err := tcpPing(context.Background(), netip.MustParseAddr("127.0.0.1"), int(port)); err != nil {
		t.Fatalf("refused should count as a reply: %v", err)
	}
}

func TestLivePingLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := Ping(ctx, netip.MustParseAddr("127.0.0.1"), 9)
	if err != nil {
		t.Fatalf("ping via %s failed: %v", res.Method, err)
	}
	if res.Method == "" {
		t.Fatal("method must always be reported")
	}
	t.Logf("loopback ping: %v via %s", res.RTT, res.Method)
}
