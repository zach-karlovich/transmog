package checks

// wireguard: is the WireGuard tunnel alive, and does it carry everything?
//
// The egress checks show where traffic sent into the tunnel exits, and a
// dead tunnel leaves them with no answer. This check says why: it reads the
// interface's own state from the kernel (what `wg show` prints, keys left
// out) and looks at the peer all IPv4 is encrypted to.
//
// A pass proves: that peer completed a handshake within the last three
// minutes. WireGuard renews its session keys every two minutes while
// traffic flows and rejects keys older than three, so a recent handshake
// means both ends hold working keys now.
//
// A pass does NOT prove: where the tunnel's traffic exits (egress-ipv4
// does), or that the LAN's traffic is sent into it (fail-closed, lan-leak).
// An old handshake is a failure only with persistent keepalive on: without
// it an idle tunnel stops renewing keys and looks the same as a dead one,
// so that is a warning.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// WireGuardFresh is the oldest handshake a live session can have
// (REJECT_AFTER_TIME in the WireGuard protocol).
const WireGuardFresh = 180 * time.Second

// WireGuard reads the tunnel's interface. The wiring only adds it to a run
// whose tunnel is WireGuard.
type WireGuard struct {
	Expect ExpectedProfile
	// Read is platform.ReadWireGuard in production.
	Read func() ([]platform.WGDevice, error)
	Now  func() time.Time // nil: time.Now
}

func (WireGuard) Info() Info {
	return Info{ID: "wireguard", Category: "egress", Scope: ScopeRouter, Impact: Health}
}

func (c WireGuard) Run(context.Context) Outcome {
	const expected = "a handshake in the last 3 minutes"
	t := c.Expect.Tunnel
	switch {
	case t.Kind != TunnelWireGuard:
		return skipped("the tunnel is not WireGuard")
	case c.Expect.Profile != config.ProfileHome:
		return skipped("the WireGuard client is off")
	case t.Interface == "":
		return Outcome{Status: Fail, Value: "no interface", Expected: expected,
			Detail: "the WireGuard client is on in the router's settings, but the router has not created its interface"}
	}
	devices, err := c.Read()
	if err != nil {
		return Outcome{Status: Warn, Value: "unreadable", Expected: expected, Detail: err.Error()}
	}
	var dev *platform.WGDevice
	for i := range devices {
		if devices[i].Name == t.Interface {
			dev = &devices[i]
		}
	}
	if dev == nil {
		return Outcome{Status: Fail, Value: "no interface", Expected: expected,
			Detail: "the WireGuard client is on, but its interface (" + t.Interface + ") does not exist: the router has not brought the tunnel up"}
	}
	peer, ok := dev.FullTunnel()
	if !ok {
		return Outcome{Status: Warn, Value: "split tunnel", Expected: expected,
			Detail: fmt.Sprintf("no peer of %s has allowed IPs covering all IPv4 (0.0.0.0/0), so only part of the traffic can go home: %s",
				t.Interface, allowedIPs(dev.Peers))}
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	about := fmt.Sprintf("peer %s, keepalive %s, all IPv4%s routed to it", orDash(endpointString(peer)), keepalive(peer), map[bool]string{true: " and IPv6"}[peer.AllV6()])
	if peer.LastHandshake.IsZero() {
		return Outcome{Status: Fail, Value: "no handshake", Expected: expected,
			Detail: "the tunnel has not completed a handshake: home does not answer from this network (its address or port changed, " +
				"or this network blocks the tunnel's UDP), or the keys do not match; " + about}
	}
	age := now().Sub(peer.LastHandshake).Round(time.Second)
	value := "handshake " + age.String() + " ago"
	switch {
	case age <= WireGuardFresh:
		return Outcome{Status: Pass, Value: value, Expected: expected, Detail: about}
	case peer.Keepalive == 0:
		return Outcome{Status: Warn, Value: value, Expected: expected,
			Detail: "persistent keepalive is off, so an idle tunnel stops renewing its keys and looks the same as a dead one; " +
				"set it to 25 seconds on the client to keep the tunnel checkable; " + about}
	}
	return Outcome{Status: Fail, Value: value, Expected: expected,
		Detail: "the tunnel stopped answering: with keepalive on its keys are renewed every two minutes while home is reachable; " + about}
}

func endpointString(p platform.WGPeer) string {
	if !p.Endpoint.IsValid() {
		return ""
	}
	return p.Endpoint.String()
}

func keepalive(p platform.WGPeer) string {
	if p.Keepalive == 0 {
		return "off"
	}
	return p.Keepalive.String()
}

func allowedIPs(peers []platform.WGPeer) string {
	var out []string
	for _, p := range peers {
		for _, a := range p.AllowedIPs {
			out = append(out, a.String())
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}
