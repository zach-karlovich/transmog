package checks

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// Addresses used by the fake networks.
var (
	routerIP    = netip.MustParseAddr("192.168.8.1")
	laptopLAN   = netip.MustParseAddr("192.168.8.20")
	hotelGW     = netip.MustParseAddr("10.20.0.1")
	laptopHotel = netip.MustParseAddr("10.20.5.6")
	laptopTS    = netip.MustParseAddr("100.90.1.2")
	laptopMV    = netip.MustParseAddr("10.64.3.4")
	nasIP       = netip.MustParseAddr("100.101.102.103")
)

// routeAll returns a SourceAddr func that routes every destination from src.
func routeAll(src netip.Addr) func(netip.Addr) (netip.Addr, error) {
	return func(netip.Addr) (netip.Addr, error) { return src, nil }
}

// noRoute is a SourceAddr func for a machine with no route anywhere.
func noRoute(netip.Addr) (netip.Addr, error) {
	return netip.Addr{}, errors.New("network is unreachable")
}

// lanNet: the laptop is on the router's LAN and everything routes via en0.
func lanNet() Network {
	return Network{
		Gateway:    platform.Gateway{IP: routerIP, Interface: "en0"},
		RouterAddr: routerIP,
		Locals:     []platform.LocalAddr{{Interface: "en0", Addr: laptopLAN}},
		SourceAddr: routeAll(laptopLAN),
	}
}

// hotelNet: the laptop is directly on a foreign network.
func hotelNet() Network {
	return Network{
		Gateway:    platform.Gateway{IP: hotelGW, Interface: "en0"},
		RouterAddr: routerIP,
		Locals:     []platform.LocalAddr{{Interface: "en0", Addr: laptopHotel}},
		SourceAddr: routeAll(laptopHotel),
	}
}

// tailscaleNet: on the router, but the laptop's own Tailscale routes dst.
func tailscaleNet() Network {
	n := lanNet()
	// tailscale0 is Tailscale's interface on every platform the tests run
	// on; a utun name is Tailscale's on macOS only.
	n.Locals = append(n.Locals, platform.LocalAddr{Interface: "tailscale0", Addr: laptopTS})
	n.SourceAddr = routeAll(laptopTS)
	return n
}

// fakeResolver answers from maps. Missing names are NXDOMAIN.
type fakeResolver struct {
	hosts map[string][]string
	errs  map[string]error
	ptr   map[string][]string
}

func (f fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if err, ok := f.errs[host]; ok {
		return nil, err
	}
	if addrs, ok := f.hosts[host]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if names, ok := f.ptr[addr]; ok {
		return names, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}

// servfail is a lookup error that is not NXDOMAIN.
var servfail = &net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true}
