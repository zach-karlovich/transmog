package checks

// wan-identity: does the router identify itself to every network it joins?
//
// Two things follow a device from hotel to hotel: its MAC address on the
// uplink, and the hostname it sends in DHCP requests. A locally
// administered MAC (the 0x02 bit) is randomized or chosen, not the one
// burned in at the factory. A hostname like GL-MT3000 names the model to
// every network's DHCP logs. Privacy, not security: warn, never fail.
//
// A pass proves: the uplink's MAC is locally administered and the DHCP
// hostname (from GL's network config) does not name the device model.

import (
	"context"
	"net"
	"strings"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// WANIdentity inspects the uplink MAC and DHCP hostname.
type WANIdentity struct {
	Net          Network
	InterfaceMAC func(name string) (net.HardwareAddr, error)
	ReadNetwork  func() ([]platform.UCISection, error) // /etc/config/network
	Hostname     func() (string, error)                // os.Hostname
	GL           bool                                  // GL.iNet firmware: advice names the GL admin panel
}

func (WANIdentity) Info() Info {
	return Info{ID: "wan-identity", Category: "router", Scope: ScopeRouter}
}

// modelNames are hostname fragments that give the device away.
var modelNames = []string{"gl-", "mt3000", "beryl", "openwrt"}

func (c WANIdentity) Run(context.Context) Outcome {
	const expected = "random MAC, no model name in DHCP"
	uplink := c.Net.Gateway.Interface
	if c.Net.GatewayErr != nil || uplink == "" {
		return Outcome{Status: Warn, Value: "no uplink", Expected: expected, Detail: "no default route, so no uplink to inspect"}
	}

	var values, notes []string
	status := Pass
	mac, err := c.InterfaceMAC(uplink)
	switch {
	case err != nil || len(mac) == 0:
		status = Warn
		values = append(values, "MAC unknown")
	case mac[0]&0x02 != 0:
		values = append(values, "random MAC")
	default:
		status = Warn
		values = append(values, "factory MAC")
		fix := "randomize or clone it in the GL admin panel"
		if !c.GL {
			fix = "set a random macaddr on the WAN device (uci set network.<device>.macaddr=...)"
		}
		notes = append(notes, uplink+" uses its factory MAC "+mac.String()+", the same on every network; "+fix)
	}

	sent, section := c.dhcpHostname(uplink)
	switch {
	case sent == "":
		values = append(values, "no hostname sent")
	case namesModel(sent):
		status = Warn
		values = append(values, "announces "+sent)
		notes = append(notes, "DHCP tells every network this is \""+sent+"\"; to send no name: uci set network."+section+".hostname='*' && uci commit network, then reconnect")
	default:
		values = append(values, "hostname "+sent)
	}
	return Outcome{Status: status, Value: strings.Join(values, ", "), Expected: expected, Detail: strings.Join(notes, "; ")}
}

// dhcpHostname returns what the uplink's DHCP client sends. OpenWrt's
// netifd (lib/netifd/proto/dhcp.sh, checked on fw 4.8.1) sends the system
// hostname when the option is missing or empty, and nothing when it is "*"
// (GL's default).
func (c WANIdentity) dhcpHostname(uplink string) (sent, section string) {
	section = "wwan"
	if strings.HasPrefix(uplink, "eth") {
		section = "wan"
	}
	sections, err := c.ReadNetwork()
	if err != nil {
		return "", section
	}
	for _, s := range sections {
		if s.Type != "interface" || s.Name != section {
			continue
		}
		switch h := s.Get("hostname"); h {
		case "*":
			return "", section
		case "":
			return c.systemHostname(), section
		default:
			return h, section
		}
	}
	return c.systemHostname(), section
}

func (c WANIdentity) systemHostname() string {
	if c.Hostname == nil {
		return ""
	}
	h, _ := c.Hostname()
	return h
}

func namesModel(h string) bool {
	h = strings.ToLower(h)
	for _, m := range modelNames {
		if strings.Contains(h, m) {
			return true
		}
	}
	return false
}
