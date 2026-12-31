package checks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// The router's firewall, as GL fw 4.8.1 ships it (abridged), with the zone
// and the forwarding seen there with Tailscale on.
const berylFirewall = `
config defaults
	option input 'ACCEPT'
config zone
	option name 'wan'
	option input 'DROP'
	option forward 'REJECT'
config rule
	option name 'Allow-DHCP-Renew'
	option src 'wan'
	option proto 'udp'
	option dest_port '68'
	option target 'ACCEPT'
	option family 'ipv4'
config rule
	option name 'Allow-IPSec-ESP'
	option src 'wan'
	option dest 'lan'
	option proto 'esp'
	option target 'ACCEPT'
config rule
	option name 'Allow-ISAKMP'
	option src 'wan'
	option dest 'lan'
	option dest_port '500'
	option proto 'udp'
	option target 'ACCEPT'
config rule
	option name 'Support-UDP-Traceroute'
	option src 'wan'
	option dest_port '33434:33689'
	option proto 'udp'
	option target 'REJECT'
config zone 'tailscale0'
	option name 'tailscale0'
	option input 'ACCEPT'
	option mtu_fix '1'
	option device 'tailscale0'
config forwarding 'wan_tailscale'
	option src 'wan'
	option dest 'tailscale0'
`

func uci(t *testing.T, text string) []platform.UCISection {
	t.Helper()
	s, err := platform.ParseUCI(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var berylListeners = []platform.Listener{
	{Proto: "tcp", Addr: netip.IPv4Unspecified(), Port: 22},
	{Proto: "tcp", Addr: netip.IPv4Unspecified(), Port: 443},
	{Proto: "tcp", Addr: netip.MustParseAddr("192.168.8.1"), Port: 8088},
	{Proto: "tcp", Addr: netip.MustParseAddr("172.20.10.2"), Port: 53},
	{Proto: "udp", Addr: netip.IPv4Unspecified(), Port: 41641},
}

func runExposure(t *testing.T, fw string, ls []platform.Listener) Outcome {
	return WANExposure{
		Net:           leakNetwork(),
		ReadFirewall:  func() ([]platform.UCISection, error) { return uci(t, fw), nil },
		ReadListeners: func() ([]platform.Listener, error) { return ls, nil },
	}.Run(context.Background())
}

func TestWANExposureGLDefaults(t *testing.T) {
	o := runExposure(t, berylFirewall, berylListeners)
	if o.Status != Pass || o.Value != "nothing open" {
		t.Fatalf("got %+v", o)
	}
	if !strings.Contains(o.Detail, "WAN to LAN allowed for esp, udp/500") {
		t.Errorf("passthrough note missing: %s", o.Detail)
	}
	if strings.Contains(o.Detail, "8088") {
		t.Errorf("a LAN-only listener is not WAN-side: %s", o.Detail)
	}
	if !strings.Contains(o.Detail, "forwarding from wan to tailscale0 not counted") {
		t.Errorf("the forwarding into the tunnel is not mentioned: %s", o.Detail)
	}
}

// GL's firewall forwards wan to tailscale0 (berylFirewall has it). That is
// not exposure while the zone holds only Tailscale's interface and does not
// masquerade. Every variant that would put a WAN packet into the tunnel
// under the router's address, or that cannot be told, must fail.
func TestWANExposureForwardingIntoTailscaleZone(t *testing.T) {
	const device = "\toption device 'tailscale0'\n"
	tests := []struct {
		name, zone string
		want       Status
	}{
		{"as GL ships it", device, Pass},
		{"masq off", device + "\toption masq '0'\n", Pass},
		{"masq on", device + "\toption masq '1'\n", Fail},
		{"masq yes", device + "\toption masq 'yes'\n", Fail},
		{"masq6 on", device + "\toption masq6 '1'\n", Fail},
		{"another device in the zone", "\tlist device 'tailscale0'\n\tlist device 'eth1'\n", Fail},
		{"zone given by network", device + "\toption network 'vpn'\n", Fail},
		{"no device", "", Fail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := runExposure(t, strings.Replace(berylFirewall, device, tt.zone, 1), berylListeners)
			noted := strings.Contains(o.Detail, "forwarding from wan to tailscale0 not counted")
			failed := strings.Contains(o.Detail, "forwarding from wan to tailscale0 (all traffic)")
			if o.Status != tt.want || noted != (tt.want == Pass) || failed != (tt.want == Fail) {
				t.Fatalf("got %s %q", o.Status, o.Detail)
			}
		})
	}
	// A forwarding into a zone the config does not define cannot be told.
	fw := strings.Replace(berylFirewall, "option name 'tailscale0'", "option name 'other'", 1)
	if o := runExposure(t, fw, berylListeners); o.Status != Fail {
		t.Fatalf("undefined zone: got %s %q", o.Status, o.Detail)
	}
}

func TestWANExposureOpenRule(t *testing.T) {
	fw := berylFirewall + "config rule\n\toption src 'wan'\n\toption proto 'tcp'\n\toption dest_port '22'\n\toption target 'ACCEPT'\n"
	o := runExposure(t, fw, berylListeners)
	if o.Status != Fail || !strings.Contains(o.Detail, "tcp/22 on every address") {
		t.Fatalf("got %+v", o)
	}
}

// udhcpc holds udp/68 open while it renews, and Allow-DHCP-Renew accepts it
// from the WAN. That is the DHCP client, not exposure (seen live 2026-09-25).
func TestWANExposureDHCPClientIsNotExposure(t *testing.T) {
	ls := append([]platform.Listener{
		{Proto: "udp", Addr: netip.IPv4Unspecified(), Port: 68},
		{Proto: "udp", Addr: netip.IPv6Unspecified(), Port: 546},
	}, berylListeners...)
	fw := berylFirewall + "config rule\n\toption name 'Allow-DHCPv6'\n\toption src 'wan'\n\toption proto 'udp'\n\toption dest_port '546'\n\toption family 'ipv6'\n\toption target 'ACCEPT'\n"
	o := runExposure(t, fw, ls)
	if o.Status != Pass || !strings.Contains(o.Detail, "DHCP client port udp/68 and udp/546 open to the WAN") {
		t.Fatalf("got %+v", o)
	}
}

func TestWANExposureAcceptPolicyAndForward(t *testing.T) {
	fw := strings.Replace(berylFirewall, "option input 'DROP'", "option input 'ACCEPT'", 1) +
		"config redirect\n\toption src 'wan'\n\toption src_dport '8443'\n\toption dest_ip '192.168.8.20'\n\toption proto 'tcp'\n"
	o := runExposure(t, fw, berylListeners)
	if o.Status != Fail || !strings.Contains(o.Detail, "port forward tcp/8443 to 192.168.8.20:8443") {
		t.Fatalf("got %+v", o)
	}
}

// Forms that open the router or the LAN without naming the wan zone in a
// rule: a wildcard source, a forwarding from wan, and a default forward
// policy of ACCEPT. Each one alone must fail; a disabled one must not.
func TestWANExposureWildcardSourceAndForwarding(t *testing.T) {
	tests := []struct {
		name, extra string
		want        Status
		detail      string
	}{
		{"rule from every zone", "config rule\n\toption src '*'\n\toption proto 'tcp'\n\toption dest_port '22'\n\toption target 'ACCEPT'\n", Fail, "tcp/22"},
		{"disabled rule from every zone", "config rule\n\toption src '*'\n\toption proto 'tcp'\n\toption dest_port '22'\n\toption target 'ACCEPT'\n\toption enabled '0'\n", Pass, ""},
		{"rule from the lan only", "config rule\n\toption src 'lan'\n\toption proto 'tcp'\n\toption dest_port '22'\n\toption target 'ACCEPT'\n", Pass, ""},
		{"forwarding from wan to lan", "config forwarding\n\toption src 'wan'\n\toption dest 'lan'\n", Fail, "forwarding from wan to lan"},
		{"forwarding from lan to wan", "config forwarding\n\toption src 'lan'\n\toption dest 'wan'\n", Pass, ""},
		{"default forward policy ACCEPT", "config defaults\n\toption forward 'ACCEPT'\n", Fail, "default forward policy is ACCEPT"},
		{"default forward policy REJECT", "config defaults\n\toption forward 'REJECT'\n", Pass, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := runExposure(t, berylFirewall+tt.extra, berylListeners)
			if o.Status != tt.want || !strings.Contains(o.Detail, tt.detail) {
				t.Fatalf("got %s %q", o.Status, o.Detail)
			}
		})
	}
}

func TestPortMatches(t *testing.T) {
	for _, tt := range []struct {
		spec string
		port uint16
		want bool
	}{{"", 1, true}, {"22", 22, true}, {"22", 23, false}, {"67-68", 68, true}, {"33434:33689", 33500, true}, {"80 443", 443, true}} {
		if got := portMatches(tt.spec, tt.port); got != tt.want {
			t.Errorf("%q %d: got %v", tt.spec, tt.port, got)
		}
	}
}

func runIdentity(t *testing.T, mac string, network string) Outcome {
	return WANIdentity{
		Net: leakNetwork(),
		InterfaceMAC: func(string) (net.HardwareAddr, error) {
			if mac == "" {
				return nil, errors.New("no such interface")
			}
			return net.ParseMAC(mac)
		},
		ReadNetwork: func() ([]platform.UCISection, error) { return uci(t, network), nil },
		Hostname:    func() (string, error) { return "GL-MT3000", nil },
	}.Run(context.Background())
}

func TestWANIdentity(t *testing.T) {
	// GL's default "*" sends no hostname (netifd dhcp.sh).
	gl := "config interface 'wwan'\n\toption proto 'dhcp'\n\toption hostname '*'\n"
	// The bit says the address is not the factory one, not that it is
	// random: the pass says what was not checked.
	if o := runIdentity(t, "ae:12:34:56:78:9a", gl); o.Status != Pass || o.Value != "not the factory MAC, no hostname sent" ||
		!strings.Contains(o.Detail, "whether it changes between networks is not checked") {
		t.Fatalf("GL default: got %+v", o)
	}
	// No option at all sends the system hostname.
	unset := "config interface 'wwan'\n\toption proto 'dhcp'\n"
	o := runIdentity(t, "ae:12:34:56:78:9a", unset)
	if o.Status != Warn || o.Value != "not the factory MAC, announces GL-MT3000" || !strings.Contains(o.Detail, "hostname='*'") {
		t.Fatalf("unset: got %+v", o)
	}
	if o := runIdentity(t, "94:83:c4:01:02:46", gl); o.Status != Warn || !strings.HasPrefix(o.Value, "factory MAC") {
		t.Fatalf("factory MAC: got %+v", o)
	}
}

// The interface section is found by the device it is bound to, not by
// guessing from the device name; the guess is the fallback for Wi-Fi
// uplinks, which the wireless config binds.
func TestUplinkSection(t *testing.T) {
	sections := uci(t, "config interface 'wan'\n\toption device 'eth0'\n\toption hostname 'home-router'\n"+
		"config interface 'tethering'\n\toption device 'usb0'\n\toption hostname '*'\n"+
		"config interface 'odd'\n\toption ifname 'wlan2 wwan0'\n"+
		"config interface 'wwan'\n\toption proto 'dhcp'\n")
	for _, tt := range []struct {
		uplink, want string
		ok           bool
	}{
		{"eth0", "wan", true}, {"usb0", "tethering", true}, {"wwan0", "odd", true},
		{"apclix0", "wwan", true}, {"eth1", "wan", true}, {"rndis0", "tethering", true},
	} {
		s, ok := uplinkSection(sections, tt.uplink)
		if ok != tt.ok || s.Name != tt.want {
			t.Errorf("%s: %q %v, want %q %v", tt.uplink, s.Name, ok, tt.want, tt.ok)
		}
	}
	if _, ok := uplinkSection(sections[:1], "apclix0"); ok {
		t.Error("no wwan section, yet found")
	}
	for in, want := range map[string]string{"wwan0": "", "usb0": "tethering", "eth1": "wan", "br-wan": "wan", "wan": "wan",
		"apclix0": "wwan", "wlan-sta0": "wwan", "pppoe-wan": "", "lan": ""} {
		if got := guessSection(in); got != want {
			t.Errorf("guess %s: %q, want %q", in, got, want)
		}
	}
	// A phone over USB: the tethering section's "*" means no name is sent.
	tethered := leakNetwork()
	tethered.Gateway.Interface = "usb0"
	o := WANIdentity{
		Net:          tethered,
		InterfaceMAC: func(string) (net.HardwareAddr, error) { return net.ParseMAC("ae:12:34:56:78:9a") },
		ReadNetwork:  func() ([]platform.UCISection, error) { return sections[1:2], nil },
		Hostname:     func() (string, error) { return "GL-AXT1800", nil },
	}.Run(context.Background())
	if o.Status != Pass || o.Value != "not the factory MAC, no hostname sent" {
		t.Fatalf("tethered: %+v", o)
	}
	for _, h := range []string{"GL-AXT1800", "slate-ax", "Flint2", "OpenWrt", "mt6000"} {
		if !namesModel(h) {
			t.Errorf("%s not seen as a model name", h)
		}
	}
	if namesModel("tablet") || namesModel("kitchen") {
		t.Error("ordinary names flagged")
	}
}

// Sections by the L3 device netifd names a point-to-point uplink, never a
// DHCPv6 section, and no claim at all for an uplink no section is bound to
// (a modem bound by its USB path).
func TestUplinkSectionByProto(t *testing.T) {
	sections := uci(t, "config interface 'wan6'\n\toption device 'eth0'\n\toption proto 'dhcpv6'\n"+
		"config interface 'wan'\n\toption device 'eth0'\n\toption proto 'pppoe'\n"+
		"config interface 'cell'\n\toption proto '3g'\n\toption device '/dev/ttyUSB2'\n"+
		"config interface 'modem_1_1_2'\n\toption proto 'qmi'\n\toption device '/sys/devices/platform/1e1c0000.xhci/usb1/1-1/1-1.2'\n")
	for _, tt := range []struct {
		uplink, want string
		ok           bool
	}{
		{"pppoe-wan", "wan", true}, {"eth0", "wan", true}, {"3g-cell", "cell", true},
		{"pppoe-cell", "", false}, {"wwan0", "", false}, {"pppoe-wan6", "", false},
	} {
		s, ok := uplinkSection(sections, tt.uplink)
		if ok != tt.ok || s.Name != tt.want {
			t.Errorf("%s: %q %v, want %q %v", tt.uplink, s.Name, ok, tt.want, tt.ok)
		}
	}
	// wan6 alone: its device matches, but a DHCPv6 section is never the
	// answer, so br-wan's guess finds the IPv4 section.
	wan := uci(t, "config interface 'wan6'\n\toption device 'br-wan'\n\toption proto 'dhcpv6'\n"+
		"config interface 'wan'\n\toption device 'eth1'\n\toption proto 'dhcp'\n\toption hostname '*'\n")
	if s, ok := uplinkSection(wan, "br-wan"); !ok || s.Name != "wan" {
		t.Errorf("br-wan: %q %v", s.Name, ok)
	}
	if _, ok := uplinkSection(wan[:1], "br-wan"); ok {
		t.Error("only wan6, yet found")
	}

	run := func(uplink string, secs []platform.UCISection) Outcome {
		n := leakNetwork()
		n.Gateway.Interface = uplink
		return WANIdentity{
			Net:          n,
			InterfaceMAC: func(string) (net.HardwareAddr, error) { return net.ParseMAC("ae:12:34:56:78:9a") },
			ReadNetwork:  func() ([]platform.UCISection, error) { return secs, nil },
			Hostname:     func() (string, error) { return "GL-MT3000", nil },
		}.Run(context.Background())
	}
	if o := run("pppoe-wan", sections); o.Status != Pass || o.Value != "not the factory MAC, no hostname sent" {
		t.Errorf("pppoe: %+v", o)
	}
	if o := run("wwan0", sections); o.Status != Warn || o.Value != "not the factory MAC, hostname unknown" ||
		!strings.Contains(o.Detail, "section not found") || strings.Contains(o.Detail, "GL-MT3000") {
		t.Errorf("modem: %+v", o)
	}
	qmi := uci(t, "config interface 'wwan'\n\toption proto 'qmi'\n\toption device 'wwan0'\n")
	if o := run("wwan0", qmi); o.Status != Warn || !strings.Contains(o.Value, "hostname unknown") || !strings.Contains(o.Detail, "qmi modem") {
		t.Errorf("qmi: %+v", o)
	}
	if o := run("eth0", sections[:1]); o.Status != Warn || !strings.Contains(o.Detail, "section not found") {
		t.Errorf("wan6 only: %+v", o)
	}
}
