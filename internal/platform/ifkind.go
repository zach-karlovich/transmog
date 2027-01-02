package platform

import "strings"

// Interface kinds, as far as the system itself tells them apart. Computer
// mode asks one question of the interface the default route leaves by: is
// it a tunnel? A wrong yes would let "Protected" be said of traffic that
// goes straight out, so a kind is claimed only on the system's own word,
// and everything else is KindUnknown, which is never a pass.
const (
	KindTunnel   = "tunnel"   // a VPN or overlay tunnel
	KindWiFi     = "wifi"     // a wireless network interface
	KindEthernet = "ethernet" // a wired one
	KindNetwork  = "network"  // a real network of another sort (a bridge, a tethered phone): not a tunnel
	KindUnknown  = ""         // cannot be classified
)

// InterfaceKind classifies a local interface.
//
// On macOS the system names every VPN interface itself: utunN for the
// tunnels that VPN apps, WireGuard and Tailscale create, ipsecN for the
// built-in IKEv2 client. enN is always a real network. On Linux the kernel
// says what an interface is (WireGuard, a tun or tap device, a wireless
// card), with the list of usual tunnel names as a fallback. On any other
// system nothing is classified.
//
// pppN is left unclassified everywhere: an L2TP or PPTP VPN gets one, and
// so does a PPPoE line to an internet provider, which is no tunnel at all.
func InterfaceKind(name string) string {
	if name == "" || strings.HasPrefix(name, "ppp") {
		return KindUnknown
	}
	return interfaceKind(name)
}

// interfaceBase is name without its unit number: "utun4" is "utun".
func interfaceBase(name string) string {
	return strings.TrimRight(name, "0123456789")
}
