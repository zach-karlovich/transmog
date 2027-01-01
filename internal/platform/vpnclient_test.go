package platform

import (
	"strings"
	"testing"
)

// glRoutePolicy is /etc/config/route_policy as GL firmware 4.8.1 ships it,
// with the two rule sections filled in the way the firmware's own scripts
// read them: a WireGuard client chosen for the primary tunnel, and a
// second tunnel through OpenVPN that is turned off.
const glRoutePolicy = `
config policy 'global'
	option enabled '1'
	option mode '0'

config default
	option type 'default'
	option via 'novpn'
	option name 'last sort default policy'
	option tunnel_id '100'
	option enabled '1'
	option mark '0x8000'

config rule_process 'gl_process'
	option from_type 'process_gid'
	option via 'novpn'
	option mark '0x8000'

config rule
	option enabled '1'
	option killswitch '1'
	option tunnel_id '10'
	option name 'Primary Tunnel'
	option via_type 'wireguard'
	option via 'wgclient1'
	option mark '0x1000'

config rule
	option enabled '0'
	option killswitch '0'
	option tunnel_id '11'
	option via_type 'openvpn'
	option via 'ovpnclient2'

config rule_process 'gl_process_vpn'
	option from_type 'process_gid'
	option via 'wgclient1'
	option mark '0x1000'
`

func TestGLVPNClients(t *testing.T) {
	sections, err := ParseUCI(strings.NewReader(glRoutePolicy))
	if err != nil {
		t.Fatal(err)
	}
	got := glVPNClients(sections)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	want := []VPNClient{
		{Kind: VPNWireGuard, Interface: "wgclient1", Enabled: true, GL: true, Mark: 0x1000, KillSwitch: true},
		{Kind: VPNOpenVPN, Interface: "ovpnclient2", GL: true, Mark: 0xb000},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("client %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

// The factory file has one tunnel with no client chosen: nothing to report.
func TestGLVPNClientsFactory(t *testing.T) {
	sections, err := ParseUCI(strings.NewReader(`
config rule
	option enabled '0'
	option killswitch '1'
	option tunnel_id '10'
	option name 'Primary Tunnel'
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := glVPNClients(sections); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

// A tunnel whose client GL has not assigned an interface to yet is still
// the user's intent; its interface and mark are unknown.
func TestGLVPNClientWithoutInterface(t *testing.T) {
	sections, _ := ParseUCI(strings.NewReader("config rule\n\toption enabled '1'\n\toption via_type 'wireguard'\n"))
	got := glVPNClients(sections)
	if len(got) != 1 || got[0].Kind != VPNWireGuard || !got[0].Enabled || got[0].Interface != "" || got[0].Mark != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestGLVPNMark(t *testing.T) {
	for iface, want := range map[string]uint32{
		"wgclient1": 0x1000, "wgclient5": 0x5000, "ovpnclient1": 0xa000, "ovpnclient5": 0xe000,
		"wgclient6": 0, "wgclient": 0, "tailscale0": 0,
	} {
		if got := glVPNMark(iface); got != want {
			t.Errorf("%s: got %#x, want %#x", iface, got, want)
		}
	}
}

const openwrtNetwork = `
config interface 'lan'
	option device 'br-lan'
	option proto 'static'

config interface 'home'
	option proto 'wireguard'
	option private_key 'not-a-key'
	list addresses '10.99.0.2/32'

config wireguard_home
	option public_key 'not-a-key'
	option endpoint_host '203.0.113.10'
	option route_allowed_ips '1'
	list allowed_ips '0.0.0.0/0'
	list allowed_ips '::/0'

config interface 'office'
	option proto 'wireguard'

config wireguard_office
	option route_allowed_ips '1'
	list allowed_ips '192.168.50.0/24'

config interface 'spare'
	option proto 'wireguard'
	option disabled '1'

config wireguard_spare
	option route_allowed_ips '1'
	option allowed_ips '0.0.0.0/1, 128.0.0.0/1'

config interface 'unrouted'
	option proto 'wireguard'

config wireguard_unrouted
	list allowed_ips '0.0.0.0/0'
`

func TestOpenWrtVPNClients(t *testing.T) {
	sections, err := ParseUCI(strings.NewReader(openwrtNetwork))
	if err != nil {
		t.Fatal(err)
	}
	got := openwrtVPNClients(sections)
	want := []VPNClient{
		{Kind: VPNWireGuard, Interface: "home", Enabled: true},
		{Kind: VPNWireGuard, Interface: "spare"}, // full tunnel, turned off
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("client %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}
