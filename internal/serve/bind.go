package serve

// Where the page may listen, decided against the live interface table.
//
// An address range alone cannot tell the LAN from the WAN: hotels, phone
// hotspots and some ISPs hand out carrier-grade NAT addresses from
// 100.64.0.0/10, the same range Tailscale uses, and many upstream networks
// use RFC 1918 addresses just like the router's LAN. So every bind is also
// checked against the interface that holds the address: a 100.64.0.0/10
// address must sit on a Tailscale interface, and on the router nothing that
// sits on an uplink (an interface carrying a default route) is ever served.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// NetState is the part of the host's network a bind decision needs.
type NetState struct {
	Locals []platform.LocalAddr
	// Uplinks are the interfaces that carry a default route, in any
	// routing table, Tailscale's own excepted: the WAN side.
	Uplinks []string
}

// ReadNetState reads interface addresses and default routes natively.
// Routing tables beyond the main one are read where the platform has them
// (Linux); elsewhere the default gateway's interface is the uplink.
func ReadNetState() (NetState, error) {
	locals, err := platform.LocalAddrs()
	if err != nil {
		return NetState{}, err
	}
	st := NetState{Locals: locals}
	add := func(dev string) {
		if dev != "" && !platform.IsTailscaleInterface(dev) && !slices.Contains(st.Uplinks, dev) {
			st.Uplinks = append(st.Uplinks, dev)
		}
	}
	if gw, err := platform.DefaultGateway(); err == nil {
		add(gw.Interface)
	}
	if pol, err := platform.ReadPolicy(); err == nil {
		for _, r := range pol.Routes {
			if r.Dst.IsValid() && r.Dst.Bits() == 0 && r.Type == platform.RouteUnicast {
				add(r.Dev)
			}
		}
	}
	return st, nil
}

// errNotLocal means the address is not on any interface yet (br-lan still
// coming up, Tailscale still connecting). It is worth retrying; the other
// refusals are not, though the listener keeps checking in case the network
// changes.
var errNotLocal = errors.New("not on any interface yet")

// checkBind decides whether ap may be served, given the interface table.
// router adds the rule that matters there: never an uplink address, which
// covers a LAN address that turns out to be the WAN's.
func checkBind(ap netip.AddrPort, st NetState, router bool) error {
	if err := ValidListenAddr(ap); err != nil {
		return err
	}
	a := ap.Addr().Unmap()
	if a.IsLoopback() {
		return nil
	}
	ifc := platform.InterfaceOf(a, st.Locals)
	switch {
	case ifc == "":
		return fmt.Errorf("%s: %w", ap, errNotLocal)
	case router && slices.Contains(st.Uplinks, ifc):
		return fmt.Errorf("%s is on %s, the uplink; refusing to serve on the WAN side", ap, ifc)
	case config.TailnetV4.Contains(a) && !platform.IsTailscaleInterface(ifc):
		return fmt.Errorf("%s is on %s, not a Tailscale interface: a 100.64.0.0/10 address there comes from the upstream network (carrier-grade NAT); refusing to serve on it", ap, ifc)
	}
	return nil
}

// bindCheck returns the live check for the given scope: it reads the
// network state (read, ReadNetState in production) once per call, however
// many addresses it vets, and only when one is not loopback.
func bindCheck(router bool, read func() (NetState, error)) func([]netip.AddrPort) []error {
	return func(aps []netip.AddrPort) []error {
		errs := make([]error, len(aps))
		var st NetState
		var stErr error
		haveState := false
		for i, ap := range aps {
			if ap.Addr().Unmap().IsLoopback() {
				errs[i] = ValidListenAddr(ap)
				continue
			}
			if !haveState {
				st, stErr = read()
				haveState = true
			}
			if stErr != nil {
				errs[i] = fmt.Errorf("%s: cannot read interfaces: %w", ap, stErr)
				continue
			}
			errs[i] = checkBind(ap, st, router)
		}
		return errs
	}
}

// DiscoverTailnet finds the router's own tailnet addresses and names. An
// address qualifies only when a Tailscale interface holds it (and, while
// tailscaled answers, only when tailscaled reports it as its own): a CGNAT
// address on the uplink is in the same range and must never be served.
func DiscoverTailnet() ([]netip.Addr, []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var reported []netip.Addr
	var names []string
	if st, err := platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket); err == nil && st.Running() {
		reported = st.Addrs
		if st.DNSName != "" {
			names = append(names, st.DNSName, strings.SplitN(st.DNSName, ".", 2)[0])
		}
	}
	locals, err := platform.LocalAddrs()
	if err != nil {
		return nil, names
	}
	return tailnetCandidates(reported, locals), names
}

// tailnetCandidates picks the IPv4 tailnet addresses held by a Tailscale
// interface. reported, when not empty, is what tailscaled says it owns;
// an address must then be in it too.
func tailnetCandidates(reported []netip.Addr, locals []platform.LocalAddr) []netip.Addr {
	var out []netip.Addr
	for _, l := range locals {
		a := l.Addr.Unmap()
		if !a.Is4() || !config.TailnetV4.Contains(a) || !platform.IsTailscaleInterface(l.Interface) {
			continue
		}
		if len(reported) > 0 && !slices.Contains(reported, a) {
			continue
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}
