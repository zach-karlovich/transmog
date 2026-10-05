package checks

// About is one plain sentence per check: what it does and what a pass
// means. The status page shows it in each check's detail and in its help
// panel, so the page explains itself when something needs diagnosing.
var About = map[string]string{
	"captive-portal":  "Asks Apple and Google over the hotel link whether anything intercepts plain web requests. Behind a portal, checks that need the internet pause.",
	"clock":           "Compares this clock with the time websites report over HTTPS. A wrong clock breaks encrypted DNS and Tailscale.",
	"on-router":        "Confirms this device's gateway is the travel router (IP and MAC), not another router.",
	"client-tunnel":   "Looks for a VPN or Tailscale on this device. If one carries traffic, results describe it, not the router.",
	"egress-ipv4":     "Asks three IP echo services where traffic comes from. Two must agree, and it must be your home IP.",
	"egress-udp":      "The same question over UDP (QUIC, video calls), asked of three STUN servers.",
	"egress-ipv6":     "Makes sure IPv6 cannot bypass the tunnel: there is no IPv6 route, or it exits at home.",
	"fail-closed":     "Simulates Tailscale dropping and shows where LAN traffic would go. With the kill switch off, it uses the hotel link while Tailscale restarts.",
	"lan-leak":        "Watches the router's live connections for a few seconds. Fails if any LAN device's traffic leaves outside the tunnel.",
	"leak-watch":      "Samples the router's connections every 10 seconds between runs. Fails if any LAN traffic left outside the tunnel since the last run.",
	"dns-path":        "Confirms this device asks the router for DNS.",
	"dns-resolver":    "Asks who answers DNS on the far end. It should be the resolver you chose, not the hotel's.",
	"dns-sinkhole":    "Looks up known ad domains: AdGuard should block them while a normal domain resolves.",
	"private-relay":   "Checks iCloud Private Relay is opted out, so Apple devices use the router's DNS.",
	"dns-reliability": "Sends a burst of lookups and a few uncached ones to the router's DNS. Every one must get an answer, quickly, with no errors.",
	"dns-adguard":     "Reads AdGuard's settings for the two that fail silently: a rate limit the whole LAN shares, and a single upstream with no fallback.",
	"plex-direct":     "Checks plex.direct names resolve, so Plex connects directly instead of relaying.",
	"nas-ping":        "Pings the NAS over the tailnet.",
	"plex-identity":   "Fetches Plex's identity from the NAS and matches the pinned ID, proving the path reaches your home.",
	"acl-blocked":     "Tries services the tailnet ACL must block, and every other device. A timeout means blocked; a refusal means the ACL let it through.",
	"tailnet-routes":  "Checks the hotel's network is not shared into your tailnet. GL advertises it; it must stay unapproved.",
	"wan-exposure":    "Lists the router's services and checks the firewall keeps them closed to the hotel network.",
	"wan-identity":    "Checks the router's MAC is randomized and it does not announce its model name.",
	"firmware":        "Names the router model and firmware, and whether transmog was verified on them.",
	"remote-access":   "Checks GL's cloud management and remote terminal are off.",
	"wifi-security":   "Checks the router's own Wi-Fi: WPA2 or WPA3, a strong key, WPS off, and guests kept apart, so no stranger joins your LAN.",
	"tailscale-key":   "Checks the router's Tailscale key will not expire soon. An expired key drops the tunnel until it is renewed.",
	"speed":           "Measures download, upload and latency. Opt-in: it uses 50 to 150 MB.",
}
