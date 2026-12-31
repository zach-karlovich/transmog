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
//
// A pass does NOT prove: that the MAC differs from one network to the
// next. A cloned or hand-set address has the same bit and is the same in
// every hotel, so the value says "not the factory MAC", never "random".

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

// modelNames are hostname fragments that give the device away: GL.iNet's
// prefix, its product names and model codes, and the stock OpenWrt name.
var modelNames = []string{
	"gl-", "openwrt",
	"beryl", "slate", "opal", "flint", "mango", "shadow", "puli", "spitz", "brume", "marble", "convexa", "mudi",
	"mt300n", "mt1300", "mt2500", "mt3000", "mt6000", "ax1800", "axt1800", "a1300", "ar750", "ar300m",
	"e750", "x750", "x3000", "xe3000", "sft1200", "b1300", "mv1000",
}

func (c WANIdentity) Run(context.Context) Outcome {
	const expected = "not the factory MAC, no model name in DHCP"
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
		values = append(values, "not the factory MAC")
		notes = append(notes, "the MAC is locally administered (randomized, cloned or set by hand), which hides the factory one; whether it changes between networks is not checked")
	default:
		status = Warn
		values = append(values, "factory MAC")
		fix := "randomize or clone it in the GL admin panel"
		if !c.GL {
			fix = "set a random macaddr on the WAN device (uci set network.<device>.macaddr=...)"
		}
		notes = append(notes, uplink+" uses its factory MAC "+mac.String()+", the same on every network; "+fix)
	}

	sent, section, known := c.dhcpHostname(uplink)
	switch {
	case !known:
		status = Warn
		values = append(values, "hostname unknown")
		notes = append(notes, section)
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

// dhcpHostname returns what the uplink's DHCP client sends and the UCI
// section that decides it. OpenWrt's netifd (lib/netifd/proto/dhcp.sh,
// checked on fw 4.8.1) sends the system hostname when the option is
// missing or empty, and nothing when it is "*" (GL's default). known is
// false when the section cannot be found or read; section then says why,
// and nothing is claimed about the hostname.
func (c WANIdentity) dhcpHostname(uplink string) (sent, section string, known bool) {
	sections, err := c.ReadNetwork()
	if err != nil {
		return "", "the network config could not be read (" + err.Error() + "), so the DHCP hostname is unknown", false
	}
	s, ok := uplinkSection(sections, uplink)
	if !ok {
		return "", "section not found: no interface in /etc/config/network is bound to " + uplink +
			" (a modem's section may name a USB path instead), so the DHCP hostname is unknown", false
	}
	switch p := s.Get("proto"); p {
	case "static", "pppoe", "pppoa", "pptp", "l2tp", "3g":
		// No DHCP client on this section: no hostname to announce.
		return "", s.Name, true
	case "qmi", "ncm", "mbim", "modemmanager", "wwan":
		// The modem's DHCP runs in a sub-interface netifd creates at
		// runtime, with options this section does not show.
		return "", "the uplink is a " + p + " modem (section " + s.Name + "), whose DHCP client is set up at runtime, so the DHCP hostname is unknown", false
	}
	switch h := s.Get("hostname"); h {
	case "*":
		return "", s.Name, true
	case "":
		return c.systemHostname(), s.Name, true
	default:
		return h, s.Name, true
	}
}

// uplinkSection finds the interface section bound to the uplink's device:
// by its device or ifname option (wired, tethered and modem uplinks); by
// the L3 device name netifd gives a point-to-point protocol, "<proto>-<section>"
// (pppoe-wan, 3g-wan); or failing that by the conventional name for its
// kind (a Wi-Fi uplink is bound through the wireless config, which names
// the network, not the device). DHCPv6 sections (wan6) are never the
// answer: their client sends no IPv4 hostname option, and they share the
// device with the IPv4 section.
func uplinkSection(sections []platform.UCISection, uplink string) (platform.UCISection, bool) {
	var ifaces []platform.UCISection
	for _, s := range sections {
		if s.Type == "interface" && s.Get("proto") != "dhcpv6" {
			ifaces = append(ifaces, s)
		}
	}
	for _, s := range ifaces {
		for _, key := range []string{"device", "ifname"} {
			for _, v := range s.Options[key] {
				for _, name := range strings.Fields(v) {
					if name == uplink {
						return s, true
					}
				}
			}
		}
	}
	if proto, name, ok := strings.Cut(uplink, "-"); ok {
		for _, s := range ifaces {
			if s.Name == name && (s.Get("proto") == proto || s.Get("proto") == "wwan") {
				return s, true
			}
		}
	}
	if guess := guessSection(uplink); guess != "" {
		for _, s := range ifaces {
			if s.Name == guess {
				return s, true
			}
		}
	}
	return platform.UCISection{}, false
}

// guessSection is the usual section name for an uplink device on GL
// firmware: wan for a cable (eth*, br-wan), wwan for a Wi-Fi repeater link,
// tethering for a phone over USB. Anything else, a cellular modem's wwan0
// among them (GL names modem sections modem_*), is "": unknown, rather
// than a guess that reads the wrong section.
func guessSection(uplink string) string {
	switch {
	case uplink == "wan", uplink == "br-wan", strings.HasPrefix(uplink, "eth"):
		return "wan"
	case strings.HasPrefix(uplink, "usb"), strings.HasPrefix(uplink, "rndis"):
		return "tethering"
	case strings.HasPrefix(uplink, "apcli"), strings.HasPrefix(uplink, "wlan"), strings.HasPrefix(uplink, "phy"):
		return "wwan"
	}
	return ""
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
