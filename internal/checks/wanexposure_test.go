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

// The Beryl's firewall, as GL fw 4.8.1 ships it (abridged).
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

func TestWANExposureBerylDefaults(t *testing.T) {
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
	if o := runIdentity(t, "ae:12:34:56:78:9a", gl); o.Status != Pass || o.Value != "random MAC, no hostname sent" {
		t.Fatalf("GL default: got %+v", o)
	}
	// No option at all sends the system hostname.
	unset := "config interface 'wwan'\n\toption proto 'dhcp'\n"
	o := runIdentity(t, "ae:12:34:56:78:9a", unset)
	if o.Status != Warn || o.Value != "random MAC, announces GL-MT3000" || !strings.Contains(o.Detail, "hostname='*'") {
		t.Fatalf("unset: got %+v", o)
	}
	if o := runIdentity(t, "94:83:c4:01:02:46", gl); o.Status != Warn || !strings.Contains(o.Value, "factory MAC") {
		t.Fatalf("factory MAC: got %+v", o)
	}
}
