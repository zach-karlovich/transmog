//go:build darwin

package platform

import (
	"strings"
	"testing"
)

// On macOS the system itself names every VPN interface: utunN for the
// tunnels that VPN apps, WireGuard and Tailscale create, ipsecN for the
// built-in IKEv2 client. Those are tunnels. Everything the system does not
// name that way is not, and a name transmog does not know stays
// unclassified, which computer mode never counts as a pass.
func TestInterfaceKindOnMacOS(t *testing.T) {
	cases := []struct {
		name, want, why string
	}{
		{"utun0", KindTunnel, "a VPN app's tunnel"},
		{"utun4", KindTunnel, "a VPN app's tunnel"},
		{"utun12", KindTunnel, "a two-digit unit is the same kind"},
		{"ipsec0", KindTunnel, "the built-in IKEv2 client"},
		{"ppp0", KindUnknown, "an L2TP VPN or a PPPoE line: the name cannot tell"},
		{"bridge0", KindNetwork, "a bridge is a real network, not a tunnel"},
		{"pdp_ip0", KindNetwork, "a tethered phone is a real network, not a tunnel"},
		{"lo0", KindUnknown, "loopback is not a way to the internet"},
		{"awdl0", KindUnknown, "AirDrop's interface"},
		{"gif0", KindUnknown, "not a name the system gives a VPN"},
		{"", KindUnknown, "no interface"},
	}
	for _, c := range cases {
		if got := InterfaceKind(c.name); got != c.want {
			t.Errorf("InterfaceKind(%q) = %q, want %q (%s)", c.name, got, c.want, c.why)
		}
	}
}

// enN is always a real network on macOS. Which sort comes from the
// system's own list, so the answer here depends on the Mac the test runs
// on, but it is never a tunnel and never unclassified, also when the list
// cannot be read.
func TestEnIsAlwaysARealNetwork(t *testing.T) {
	for _, name := range []string{"en0", "en99"} {
		switch got := InterfaceKind(name); got {
		case KindWiFi, KindEthernet, KindNetwork:
		default:
			t.Errorf("InterfaceKind(%q) = %q, want Wi-Fi, Ethernet or a plain network", name, got)
		}
	}
}

// plistEntry is one interface as NetworkInterfaces.plist lists it. The keys
// are in the order macOS writes them (sorted), with the strings that sit
// between the name and the type: the hardware path, which ends in the
// interface's own name, and the name System Settings shows. ifType ""
// leaves the type out.
func plistEntry(name, shown, ifType string) string {
	entry := `		<dict>
			<key>Active</key>
			<true/>
			<key>BSD Name</key>
			<string>` + name + `</string>
			<key>IOBuiltin</key>
			<true/>
			<key>IOInterfaceNamePrefix</key>
			<string>en</string>
			<key>IOInterfaceType</key>
			<integer>6</integer>
			<key>IOPathMatch</key>
			<string>IOService:/AppleARMPE/arm-io/ethernet@0/IOSkywalkLegacyEthernet/` + name + `</string>
			<key>SCNetworkInterfaceInfo</key>
			<dict>
				<key>UserDefinedName</key>
				<string>` + shown + `</string>
			</dict>
`
	if ifType != "" {
		entry += `			<key>SCNetworkInterfaceType</key>
			<string>` + ifType + `</string>
`
	}
	return entry + "		</dict>\n"
}

// plistOf wraps entries the way the file does. A real file has a Model
// string after the list. Here it reads "Ethernet" on purpose, so a reader
// that ran past the last interface looking for a type would be caught.
func plistOf(entries ...string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Interfaces</key>
	<array>
` + strings.Join(entries, "") + `	</array>
	<key>Model</key>
	<string>Ethernet</string>
</dict>
</plist>
`
}

// The kind of an en interface is what the system's list says for exactly
// that interface: Wi-Fi (IEEE80211) or Ethernet. When the list does not
// say, it is still a real network, so the answer is a plain network: never
// a guess at Wi-Fi or Ethernet, and never a tunnel.
func TestEnKind(t *testing.T) {
	list := plistOf(
		plistEntry("en0", "Wi-Fi", "IEEE80211"),
		plistEntry("en1", "Thunderbolt 1", "Ethernet"),
		plistEntry("en10", "USB Wi-Fi", "IEEE80211"),
		plistEntry("en5", "Listed without a type", ""),
		plistEntry("en6", "USB 10/100/1000 LAN", "Ethernet"),
		plistEntry("en8", "Something newer", "SomethingNewer"),
		plistEntry("en9", "Last, without a type", ""),
	)
	cases := []struct {
		name, plist, iface, want string
	}{
		{"Wi-Fi", list, "en0", KindWiFi},
		{"Ethernet", list, "en1", KindEthernet},
		{"a USB Ethernet adapter", list, "en6", KindEthernet},
		{"en10 is not en1", list, "en10", KindWiFi},
		{"en1 is not en10", plistOf(plistEntry("en10", "USB Wi-Fi", "IEEE80211"), plistEntry("en1", "Thunderbolt 1", "Ethernet")), "en1", KindEthernet},
		{"listed without a type: the next interface's type is not borrowed", list, "en5", KindNetwork},
		{"a type this version does not know", list, "en8", KindNetwork},
		{"last in the list without a type: the Model string is not a type", list, "en9", KindNetwork},
		{"not in the list", list, "en7", KindNetwork},
		{"an empty list", plistOf(), "en0", KindNetwork},
		{"no list at all", "", "en0", KindNetwork},
		{"not a property list", "not a property list", "en0", KindNetwork},
	}
	for _, c := range cases {
		if got := enKind(c.plist, c.iface); got != c.want {
			t.Errorf("%s: enKind(%q) = %q, want %q", c.name, c.iface, got, c.want)
		}
	}
}
