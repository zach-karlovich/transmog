//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// sysNet is where the kernel describes each interface.
const sysNet = "/sys/class/net"

func interfaceKind(name string) string { return sysKind(sysNet, name) }

// ARP hardware types, as /sys/class/net/<name>/type gives them.
const (
	arphrdEther = "1"
	arphrdPPP   = "512"
)

// The device kind in /sys/class/net/<name>/tun_flags (IFF_TUN, IFF_TAP).
const (
	iffTun    = 0x1
	iffTunTap = 0x3
)

// sysKind classifies name from the kernel's own description under root:
//
//   - uevent names the device type: "wireguard", "wlan" and others;
//   - tun_flags exists for a tun or tap device. A tun device (layer 3) is
//     what OpenVPN, Tailscale and most VPN apps create. A tap device
//     (layer 2) is also the only uplink of a rootless container and of
//     many virtual machines, which is no tunnel at all, so it is left
//     unclassified;
//   - wireless exists for a wireless card;
//   - device exists for real hardware, and type says Ethernet.
//
// When the kernel does not say, the usual tunnel names count (wg0, tun0,
// tailscale0 and so on): see IsTunnelInterface.
func sysKind(root, name string) string {
	dir := filepath.Join(root, filepath.Base(name))
	exists := func(file string) bool {
		_, err := os.Stat(filepath.Join(dir, file))
		return err == nil
	}
	read := func(file string) string {
		b, _ := os.ReadFile(filepath.Join(dir, file))
		return strings.TrimSpace(string(b))
	}
	devtype := ""
	for _, line := range strings.Split(read("uevent"), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "DEVTYPE="); ok {
			devtype = v
		}
	}
	hw := read("type")
	switch {
	case devtype == "ppp" || hw == arphrdPPP:
		return KindUnknown
	case devtype == "wireguard":
		return KindTunnel
	case exists("tun_flags"):
		if flags, err := strconv.ParseUint(strings.TrimPrefix(read("tun_flags"), "0x"), 16, 32); err == nil && flags&iffTunTap == iffTun {
			return KindTunnel
		}
		return KindUnknown
	case devtype == "wlan" || exists("wireless") || exists("phy80211"):
		return KindWiFi
	case hw == arphrdEther && exists("device"):
		return KindEthernet
	case hw == arphrdEther:
		return KindNetwork // a bridge, a bond, a VLAN, a virtual pair
	case IsTunnelInterface(name):
		return KindTunnel
	}
	return KindUnknown
}
