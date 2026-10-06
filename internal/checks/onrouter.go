package checks

// on-router: is this machine actually behind the router?
//
// A pass proves: the default gateway has the router's LAN IP AND the MAC
// configured in router_mac. Without router_mac the result is warn, because
// every GL.iNet router ships with 192.168.8.1, including one a hotel might
// run.
//
// A pass does NOT prove: that the Wi-Fi network is your own (reading
// the SSID on macOS needs CoreWLAN and location permission, both out of
// reach for a CGO-free binary).

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

// OnRouterCheck compares the default gateway with the configured router.
type OnRouterCheck struct {
	Net       Network
	RouterMAC string // lowercase aa:bb:cc:dd:ee:ff, or "" when not configured
	// NeighborMAC is platform.NeighborMAC in production.
	NeighborMAC func(netip.Addr) (net.HardwareAddr, error)
	// Nudge sends one harmless packet to the gateway so the kernel resolves
	// its MAC. Only ever called with the gateway's own address.
	Nudge func(netip.Addr)
}

func (OnRouterCheck) Info() Info {
	return Info{ID: "on-router", Category: "network", Scope: ScopeClient}
}

func (c OnRouterCheck) Run(context.Context) Outcome {
	expected := c.Net.RouterAddr.String()
	if c.RouterMAC != "" {
		expected += " / " + c.RouterMAC
	}
	if c.Net.GatewayErr != nil {
		return Outcome{Status: Warn, Value: "no default route", Expected: expected,
			Detail: "cannot identify the gateway (" + c.Net.GatewayErr.Error() + "); a VPN that splits the default route also causes this"}
	}

	gw := c.Net.Gateway
	value := gw.IP.String() + " via " + orDash(gw.Interface)
	if c.Net.RouterGuessed {
		return Outcome{Status: Skip, Value: value, Expected: expected,
			Detail: "router_lan_ip is not set, so the default gateway is taken as the router; set router_lan_ip and router_mac to verify it"}
	}
	if !c.Net.OnRouterLAN() {
		return Outcome{Status: Warn, Value: value, Expected: expected,
			Detail: "not on the travel router: the default gateway is another router, so results describe this network, not the travel setup"}
	}

	mac, err := c.readMAC(gw.IP)
	if err == nil && mac == nil && c.Nudge != nil {
		// Cold neighbor cache (just woke up or joined): warm it and retry.
		c.Nudge(gw.IP)
		mac, err = c.readMAC(gw.IP)
	}
	if err != nil || mac == nil {
		return Outcome{Status: Warn, Value: value, Expected: expected,
			Detail: "gateway IP matches but its MAC could not be read, so the router's identity is unverified"}
	}
	value += ", mac " + mac.String()

	switch {
	case c.RouterMAC == "":
		return Outcome{Status: Warn, Value: value, Expected: expected,
			Detail: "gateway IP matches but any GL.iNet router uses it; set router_mac to \"" + mac.String() + "\" to verify identity"}
	case strings.EqualFold(mac.String(), c.RouterMAC):
		return Outcome{Status: Pass, Value: value, Expected: expected,
			Detail: "the default gateway is the travel router (IP and MAC match)"}
	default:
		return Outcome{Status: Fail, Value: value, Expected: expected,
			Detail: "gateway has the travel router's IP but a different MAC: this is another router"}
	}
}

// readMAC returns the gateway's MAC, treating an incomplete neighbor entry
// (all zeros) the same as a missing one.
func (c OnRouterCheck) readMAC(ip netip.Addr) (net.HardwareAddr, error) {
	mac, err := c.NeighborMAC(ip)
	if err != nil || len(mac) == 0 {
		return nil, err
	}
	for _, b := range mac {
		if b != 0 {
			return mac, nil
		}
	}
	return nil, nil
}
