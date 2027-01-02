package checks

// Names is a short plain name per check, for people who do not know the
// check IDs. The status page shows it as each row's label and keeps the ID
// in the detail, where it matches the terminal output and the docs.
// Services (svc-<name>) are named after the service by the page itself.
var Names = map[string]string{
	"captive-portal":  "Wi-Fi login page",
	"clock":           "Clock",
	"on-router":       "Connected to the router",
	"client-tunnel":   "VPN on this device",
	"tunnel-route":    "Default route",
	"egress-ipv4":     "Public IP",
	"egress-udp":      "Public IP for UDP",
	"egress-ipv6":     "IPv6",
	"fail-closed":     "If the tunnel drops",
	"lan-leak":        "Leaks right now",
	"leak-watch":      "Leaks between runs",
	"wireguard":       "WireGuard tunnel",
	"dns-path":        "DNS goes to the router",
	"dns-resolver":    "DNS resolver",
	"dns-sinkhole":    "Ad blocking",
	"private-relay":   "iCloud Private Relay",
	"dns-reliability": "DNS reliability",
	"dns-adguard":     "AdGuard settings",
	"plex-direct":     "Plex direct names",
	"nas-ping":        "Home server ping",
	"plex-identity":   "Reached home",
	"acl-blocked":     "Tailscale access rules",
	"tailnet-routes":  "Shared networks",
	"wan-exposure":    "Firewall to the WAN",
	"wan-identity":    "Router identity",
	"firmware":        "Firmware",
	"remote-access":   "Remote access",
	"wifi-security":   "Wi-Fi security",
	"tailscale-key":   "Tailscale key",
	"speed":           "Speed",
}

// About is one plain sentence per check: what it does and what a pass
// means. The status page shows it in each check's detail and in its help
// panel, so the page explains itself when something needs diagnosing.
var About = map[string]string{
	"captive-portal":  "Asks Apple and Google over the upstream network whether anything intercepts plain web requests. Behind a login page, checks that need the internet pause.",
	"clock":           "Compares this clock with the time websites report over HTTPS. A wrong clock breaks encrypted DNS and Tailscale.",
	"on-router":       "Confirms this device's gateway is the travel router (IP and MAC), not another router.",
	"client-tunnel":   "Looks for a VPN or Tailscale on this device. If one carries traffic, results describe it, not the router.",
	"tunnel-route":    "Reads this computer's routing table to see whether traffic for the internet goes into a VPN tunnel. Nothing is sent over the network for it.",
	"egress-ipv4":     "Asks three IP echo services for your public IP. Two must agree. With a tunnel home, it must be your home IP.",
	"egress-udp":      "The same question over UDP (used by QUIC and video calls), asked of three STUN servers.",
	"egress-ipv6":     "Makes sure IPv6 cannot go around the tunnel: there is no IPv6 route, or it exits at home.",
	"fail-closed":     "Simulates the tunnel dropping and shows where LAN traffic would go. With the kill switch off, it uses the upstream network while Tailscale restarts. It reads IPv4 rules only.",
	"lan-leak":        "Watches the router's live connections (conntrack) for a few seconds. Fails if any LAN device's traffic leaves outside the tunnel.",
	"leak-watch":      "Watches every new connection the router tracks between runs, and reads the whole table every 10 seconds to catch up. Fails if any LAN traffic left outside the tunnel since the last run.",
	"wireguard":       "Reads the WireGuard tunnel's state from the kernel. Fails if the tunnel has not renewed its keys with home in the last three minutes, which means it carries nothing.",
	"dns-path":        "Confirms this device asks the router for DNS.",
	"dns-resolver":    "Asks who answers DNS on the far end. It should be the resolver you chose, not the local network's.",
	"dns-sinkhole":    "Looks up known ad domains: the router's DNS should block them while a normal domain still resolves.",
	"private-relay":   "Checks iCloud Private Relay is opted out, so Apple devices use the router's DNS.",
	"dns-reliability": "Sends a burst of lookups and a few uncached ones to the router's DNS. Every one must get an answer, quickly, with no errors.",
	"dns-adguard":     "Reads AdGuard's settings for the two that fail silently: a rate limit the whole LAN shares, and a single upstream with no fallback.",
	"plex-direct":     "Checks plex.direct names resolve, so Plex connects directly instead of relaying.",
	"nas-ping":        "Pings your home server over the tailnet.",
	"plex-identity":   "Fetches Plex's identity from your home server and matches the pinned ID, proving the path reaches your home.",
	"acl-blocked":     "Tries services your Tailscale access rules must block, while your home server (or an http service with a pinned text) proves the path works. A timeout means blocked; a refused connection means the rules let it through.",
	"tailnet-routes":  "Checks the local network is not shared into your tailnet. GL advertises it; it must stay unapproved.",
	"wan-exposure":    "Lists the router's services and checks the firewall keeps them closed to the upstream network. It reads the firewall config, not the live rules, so a rule added by hand on the command line is not seen.",
	"wan-identity":    "Checks the router does not show its factory MAC to the network and does not announce its model name.",
	"firmware":        "Names the router model and firmware, and whether transmog was verified on them.",
	"remote-access":   "Checks GL's cloud management and remote terminal are off.",
	"wifi-security":   "Checks the router's own Wi-Fi: WPA2 or WPA3, a strong key, WPS off, and guests kept apart, so no stranger joins your LAN.",
	"tailscale-key":   "Checks the router's Tailscale key will not expire soon. An expired key drops the tunnel until it is renewed.",
	"speed":           "Measures download, upload and latency. Opt-in: it uses 50 to 150 MB.",
}
