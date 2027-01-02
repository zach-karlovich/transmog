//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSysNet builds a stand-in for /sys/class/net in a temp directory and
// returns its path. Each interface is a directory. In files, a name that
// ends in "/" is a directory (the kernel's "device" and "wireless"
// entries), any other name is a file with that text. An interface with no
// files at all gets no directory: the kernel does not describe it.
func fakeSysNet(t *testing.T, iface string, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, iface, name)
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// uevent is the kernel's uevent file for an interface. devtype "" leaves
// the DEVTYPE line out, as the kernel does for a plain Ethernet card.
func uevent(iface, devtype string) string {
	s := ""
	if devtype != "" {
		s = "DEVTYPE=" + devtype + "\n"
	}
	return s + "INTERFACE=" + iface + "\nIFINDEX=7\n"
}

// Hardware types, as the kernel writes them in the type file.
const (
	typeEthernet = "1\n"
	typeLoopback = "772\n"
	typePPP      = "512\n"
	typeNone     = "65534\n" // what a tun or WireGuard device has
	typeGRE      = "778\n"
	typeTunnel   = "768\n"
)

// On Linux the kernel says what an interface is, and its word decides:
// WireGuard and tun devices are tunnels, a wireless card is Wi-Fi, real
// Ethernet hardware is Ethernet, and anything else of the Ethernet type (a
// bridge, a bond) is a plain network. A wrong "tunnel" would let
// "Protected" be said of traffic that goes straight out, so a name alone
// counts only when the kernel says nothing.
func TestSysKind(t *testing.T) {
	cases := []struct {
		about string
		iface string
		files map[string]string
		want  string
	}{
		// Tunnels.
		{"WireGuard, by the kernel's device type", "wg0",
			map[string]string{"uevent": uevent("wg0", "wireguard"), "type": typeNone}, KindTunnel},
		{"WireGuard under a name that says nothing", "home",
			map[string]string{"uevent": uevent("home", "wireguard"), "type": typeNone}, KindTunnel},
		{"a tun device, which OpenVPN and most VPN apps create", "tun0",
			map[string]string{"uevent": uevent("tun0", ""), "type": typeNone, "tun_flags": "0x1001\n"}, KindTunnel},
		{"a tun device under a name that says nothing", "corp",
			map[string]string{"uevent": uevent("corp", ""), "type": typeNone, "tun_flags": "0x1001\n"}, KindTunnel},
		{"a tun device with other flags set", "tun1",
			map[string]string{"uevent": uevent("tun1", ""), "type": typeNone, "tun_flags": "0x5001\n"}, KindTunnel},

		// A tap device is what a rootless container and many virtual
		// machines have as their only network, so it is never called a
		// tunnel, whatever it is named. A VPN in tap mode reads as
		// "cannot tell", which is never a pass.
		{"a tap device: a container's or a virtual machine's uplink", "tap0",
			map[string]string{"uevent": uevent("tap0", ""), "type": typeEthernet, "tun_flags": "0x1002\n"}, KindUnknown},
		{"a tap device under a tunnel's usual name", "tun0",
			map[string]string{"uevent": uevent("tun0", ""), "type": typeEthernet, "tun_flags": "0x1002\n"}, KindUnknown},
		{"tun_flags that cannot be read as a number", "tun0",
			map[string]string{"uevent": uevent("tun0", ""), "type": typeNone, "tun_flags": "nonsense\n"}, KindUnknown},

		// Wi-Fi. A wireless card is real hardware of the Ethernet type
		// too, and must not read as a wired card.
		{"a wireless card: device type, wireless entry and hardware", "wlan0",
			map[string]string{"uevent": uevent("wlan0", "wlan"), "type": typeEthernet, "device/": "", "wireless/": ""}, KindWiFi},
		{"a wireless card known by its wireless entry alone", "wlp3s0",
			map[string]string{"uevent": uevent("wlp3s0", ""), "type": typeEthernet, "device/": "", "wireless/": ""}, KindWiFi},
		{"a wireless card known by its device type alone", "wlan1",
			map[string]string{"uevent": uevent("wlan1", "wlan"), "type": typeEthernet, "device/": ""}, KindWiFi},
		{"a wireless card on a kernel without the old wireless entry", "wlo1",
			map[string]string{"uevent": uevent("wlo1", ""), "type": typeEthernet, "device/": "", "phy80211/": ""}, KindWiFi},

		// Wired, and other real networks.
		{"a wired card: Ethernet type and real hardware", "eth0",
			map[string]string{"uevent": uevent("eth0", ""), "type": typeEthernet, "device/": ""}, KindEthernet},
		{"a wired card under a predictable name", "enp2s0",
			map[string]string{"uevent": uevent("enp2s0", ""), "type": typeEthernet, "device/": ""}, KindEthernet},
		{"a bridge: Ethernet type, no hardware behind it", "br-lan",
			map[string]string{"uevent": uevent("br-lan", "bridge"), "type": typeEthernet, "bridge/": ""}, KindNetwork},
		{"a bond: Ethernet type, no hardware behind it", "bond0",
			map[string]string{"uevent": uevent("bond0", "bond"), "type": typeEthernet}, KindNetwork},

		// PPP is an L2TP VPN or a PPPoE internet line: never a tunnel.
		{"a PPP link, by hardware type and device type", "ppp0",
			map[string]string{"uevent": uevent("ppp0", "ppp"), "type": typePPP}, KindUnknown},
		{"a PPPoE line as OpenWrt names it, by hardware type alone", "pppoe-wan",
			map[string]string{"uevent": uevent("pppoe-wan", ""), "type": typePPP}, KindUnknown},
		{"a PPP link, by device type alone", "ppp1",
			map[string]string{"uevent": uevent("ppp1", "ppp")}, KindUnknown},
		{"a PPP link named like a tunnel is still not one", "tun-isp",
			map[string]string{"uevent": uevent("tun-isp", "ppp"), "type": typePPP}, KindUnknown},

		// The kernel's word beats the name.
		{"a wired card someone named like a tunnel", "wg1",
			map[string]string{"uevent": uevent("wg1", ""), "type": typeEthernet, "device/": ""}, KindEthernet},
		{"a bridge someone named like a tunnel", "tun9",
			map[string]string{"uevent": uevent("tun9", "bridge"), "type": typeEthernet}, KindNetwork},

		// The kernel says nothing useful: the usual tunnel names count,
		// and nothing else does.
		{"an IPsec interface: no kernel word, a usual tunnel name", "ipsec0",
			map[string]string{"uevent": uevent("ipsec0", ""), "type": typeTunnel}, KindTunnel},
		{"no entry at all, a usual tunnel name", "tailscale0", nil, KindTunnel},
		{"a GRE interface: no kernel word, not a usual tunnel name", "gre1",
			map[string]string{"uevent": uevent("gre1", ""), "type": typeGRE}, KindUnknown},
		{"loopback", "lo",
			map[string]string{"uevent": uevent("lo", ""), "type": typeLoopback}, KindUnknown},
		{"no entry at all, an ordinary name", "eth7", nil, KindUnknown},
	}
	for _, c := range cases {
		root := fakeSysNet(t, c.iface, c.files)
		if got := sysKind(root, c.iface); got != c.want {
			t.Errorf("%s: sysKind(%q) = %q, want %q", c.about, c.iface, got, c.want)
		}
	}
}

// Each interface is read from its own directory: a WireGuard device next
// to a wired card does not make the wired card a tunnel.
func TestSysKindReadsOnlyTheInterfaceAsked(t *testing.T) {
	root := fakeSysNet(t, "wg0", map[string]string{"uevent": uevent("wg0", "wireguard"), "type": typeNone})
	eth := filepath.Join(root, "eth0")
	if err := os.MkdirAll(filepath.Join(eth, "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(eth, "type"), []byte(typeEthernet), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := sysKind(root, "eth0"); got != KindEthernet {
		t.Errorf("eth0 next to wg0 = %q, want %q", got, KindEthernet)
	}
	if got := sysKind(root, "wg0"); got != KindTunnel {
		t.Errorf("wg0 next to eth0 = %q, want %q", got, KindTunnel)
	}
}

// Through the real /sys: loopback exists on every Linux system and is
// never a tunnel, and a ppp name is refused before the kernel is asked.
func TestInterfaceKindOnLinux(t *testing.T) {
	for _, name := range []string{"lo", "ppp0"} {
		if got := InterfaceKind(name); got != KindUnknown {
			t.Errorf("InterfaceKind(%q) = %q, want it unclassified", name, got)
		}
	}
}
