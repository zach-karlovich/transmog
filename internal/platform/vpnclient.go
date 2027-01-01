package platform

// VPN clients in the router's own settings: the tunnel the user asked for,
// independent of whether it is up. Two layouts are read, both from UCI
// files, so no build tag and the parsers are tested everywhere.
//
// GL.iNet firmware 4.8 (read from the firmware's own scripts on a GL-MT3000
// with 4.8.1: rtp2.sh, setup_instance, the wgclient protocol handler):
// /etc/config/route_policy has one `rule` section per tunnel. `enabled` is
// the on/off the admin page and the side switch write, `via` names the
// interface (wgclient1 to wgclient5, ovpnclient1 to ovpnclient5), and
// `killswitch` is "Block Non-VPN Traffic" for that tunnel. GL's firewall
// marks the traffic it sends into a tunnel (0x1000 for wgclient1, 0x2000
// for wgclient2, ...; 0xa000 for ovpnclient1, ...; mask 0xf000), a rule at
// priority 6000 looks that mark up in the tunnel's own table, and the table
// keeps a blackhole default route behind the tunnel's. Firmware before 4.8
// lays this out differently and is not read.
//
// Stock OpenWrt: /etc/config/network has an `interface` with proto
// wireguard, and its peers in `wireguard_<name>` sections. Only an
// interface with a peer that routes all IPv4 (route_allowed_ips with
// 0.0.0.0/0, or its two halves) counts: a tunnel to one subnet is not
// where the internet traffic goes.

import (
	"errors"
	"io/fs"
	"strconv"
	"strings"
)

// VPN client kinds.
const (
	VPNWireGuard = "wireguard"
	VPNOpenVPN   = "openvpn"
)

// VPNClient is one VPN client the router is set up with.
type VPNClient struct {
	Kind string
	// Interface is the tunnel's interface ("wgclient1", "wg0"); "" when GL
	// has not assigned one yet.
	Interface string
	Enabled   bool
	GL        bool // GL firmware's VPN client; the two fields below are GL's
	// Mark is what GL's firewall puts on the traffic it sends into this
	// tunnel (under mask 0xf000); 0 when unknown.
	Mark uint32
	// KillSwitch is GL's "Block Non-VPN Traffic" for this tunnel: when the
	// tunnel drops, its traffic keeps the mark and meets the blackhole
	// route instead of going out directly.
	KillSwitch bool
}

// GLVPNMask is the mask of GL's VPN marks.
const GLVPNMask = 0xf000

// ReadVPNClients reads the router's VPN clients: GL's when its policy file
// exists, otherwise stock OpenWrt's WireGuard interfaces. A router with
// neither file has none.
func ReadVPNClients() ([]VPNClient, error) {
	policy, err := ReadUCI("route_policy")
	switch {
	case err == nil:
		return glVPNClients(policy), nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	network, err := ReadUCI("network")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return openwrtVPNClients(network), err
}

// glVPNClients lists the tunnels in GL's route_policy.
func glVPNClients(policy []UCISection) []VPNClient {
	var out []VPNClient
	for _, s := range policy {
		if s.Type != "rule" {
			continue
		}
		via := s.Get("via")
		c := VPNClient{GL: true, Enabled: s.Get("enabled") == "1", KillSwitch: s.Get("killswitch") == "1"}
		switch {
		case strings.HasPrefix(via, "wgclient") || s.Get("via_type") == "wireguard":
			c.Kind = VPNWireGuard
		case strings.HasPrefix(via, "ovpnclient") || s.Get("via_type") == "openvpn":
			c.Kind = VPNOpenVPN
		default:
			continue // "novpn", or a tunnel with no client chosen
		}
		if strings.HasPrefix(via, "wgclient") || strings.HasPrefix(via, "ovpnclient") {
			c.Interface = via
			c.Mark = glVPNMark(via)
		}
		out = append(out, c)
	}
	return out
}

// glVPNMark is the mark GL gives traffic for one of its VPN interfaces: the
// base for the kind plus the interface's number, as get_mark_of_interface
// in the firmware's rtp2.sh computes it. 0 for a name it would reject.
func glVPNMark(iface string) uint32 {
	base := uint32(0)
	switch {
	case strings.HasPrefix(iface, "wgclient"):
		base = 0x1
	case strings.HasPrefix(iface, "ovpnclient"):
		base = 0xa
	default:
		return 0
	}
	n, err := strconv.Atoi(iface[len(iface)-1:])
	if err != nil || n < 1 || n > 5 {
		return 0
	}
	return (base + uint32(n) - 1) << 12
}

// openwrtVPNClients lists stock OpenWrt's full-tunnel WireGuard interfaces.
func openwrtVPNClients(network []UCISection) []VPNClient {
	var out []VPNClient
	for _, s := range network {
		if s.Type != "interface" || s.Get("proto") != "wireguard" || s.Name == "" {
			continue
		}
		full := false
		for _, p := range network {
			if p.Type == "wireguard_"+s.Name && p.Get("route_allowed_ips") == "1" && allIPv4(p.Options["allowed_ips"]) {
				full = true
			}
		}
		if full {
			out = append(out, VPNClient{
				Kind: VPNWireGuard, Interface: s.Name,
				Enabled: s.Get("disabled") != "1" && s.Get("auto") != "0",
			})
		}
	}
	return out
}

// allIPv4 reports whether allowed_ips values (a list, or one option with
// several words) cover every IPv4 address.
func allIPv4(values []string) bool {
	var lo, hi bool
	for _, v := range values {
		for _, w := range strings.Fields(strings.ReplaceAll(v, ",", " ")) {
			switch w {
			case "0.0.0.0/0":
				return true
			case "0.0.0.0/1":
				lo = true
			case "128.0.0.0/1":
				hi = true
			}
		}
	}
	return lo && hi
}
