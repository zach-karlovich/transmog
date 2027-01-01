package platform

import (
	"runtime"
	"strings"
)

// IsTailscaleInterface reports whether name is Tailscale's own interface,
// strictly: tailscale0 (any "tailscale" name) on Linux, the router
// included. On macOS the Tailscale app gets a utunN interface, a name it
// shares with every other VPN there, so utun counts too; callers that
// serve on it also require a 100.64.0.0/10 address, and ones that can
// ask tailscaled whether it owns the address.
func IsTailscaleInterface(name string) bool {
	return isTailscaleInterface(runtime.GOOS, name)
}

func isTailscaleInterface(goos, name string) bool {
	if strings.HasPrefix(name, "tailscale") {
		return true
	}
	return goos == "darwin" && strings.HasPrefix(name, "utun")
}

// tunnelPrefixes are interface names used by VPN and overlay tunnels on
// macOS and Linux. "ovpn" is GL firmware's OpenVPN client (ovpnclient1).
var tunnelPrefixes = []string{"utun", "tun", "wg", "ovpn", "tailscale", "ipsec", "ppp", "gpd", "zt"}

// IsTunnelInterface reports whether name looks like any VPN or overlay
// tunnel (Tailscale, WireGuard, OpenVPN, IPsec, ZeroTier and the like).
// It is broad on purpose, for describing paths; it never means Tailscale.
func IsTunnelInterface(name string) bool {
	for _, p := range tunnelPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
