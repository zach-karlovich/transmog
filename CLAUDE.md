# transmog

Network/security/privacy validation tool. Runs from a laptop as a client on the travel
router's LAN (CLI mode) and, later, ON the router as an agent serving a status page.
The router's SSID is `your-wifi`.

## Platforms
- Dev: macOS arm64 (MacBook Air, primary) and Linux amd64 (Arch). Both must build and run.
- Deploy target: GL.iNet Beryl AX (GL-MT3000), GL firmware 4.x (OpenWrt-based), linux/arm64,
  512 MB RAM, limited flash. Keep the binary small, avoid opkg dependencies.
- Builds: CGO_ENABLED=0 everywhere. Targets: host, linux/amd64, linux/arm64 (Beryl).
- Platform-specific code lives in internal/platform behind file build tags (_darwin.go, _linux.go).
  Default route, interface and address discovery done natively in Go, not by parsing
  `route`/`ip` output.
- Makefile must work with macOS's GNU make 3.81 (no .ONESHELL or newer features).
  Any shell scripts are POSIX sh: no bash 4 features, no `sed -i`, no GNU-only flags.
- ICMP: unprivileged ("udp" ping) on darwin, privileged when root on the router, TCP-connect
  fallback when neither works. Report which method was used.

## Modes
- `transmog run`: run checks once, print a table, write JSON (CLI, laptop or router)
- `transmog serve`: agent mode on the router (v1)
- Each check declares where it is valid: client, router, or both. Skip with a reason otherwise.

## Setup being validated
- Beryl joins hotel Wi-Fi or ethernet as WAN, runs Tailscale, masquerades LAN clients into the tailnet
- Exit node (home Pi "homepi") toggled with Custom Exit Node in the GL.iNet UI or the side switch:
  deploy/transmog.switch (installed as /etc/gl-switch.d/transmog.sh) sets GL's exit node setting
  (away from the dot = on = home). Router mode takes the expected profile from that setting (the
  user's intent), not from tailscaled, and reads the switch position from GPIO.
- GL fw 4.8.1 fails open (it marks LAN packets 0x8000 and rule 6000 sends them to main once
  Tailscale's rules are gone). The kill switch (blackhole per br-* at priority 5299, synced to the
  exit node setting by `serve`) closes it but is opt-in (`kill_switch`, default false): it cut all
  internet during a live tunnel outage on 2026-09-24. Default is report, not block.
  `transmog failtest` proves either mode with live traffic.
- Home Plex on a Synology NAS that runs Tailscale itself; transmog targets its tailnet IP on :32400.
  (tailnet_routes still supports subnet-routed targets.) Every probe beyond one Plex /identity
  request waits until the identity matches the pinned plex_machine_id, because routing through the
  Beryl alone does not prove the path reaches home.
- Beryl is a tagged node; ACL should allow only NAS:32400, Home Assistant on hassbox:8123 (a Settings
  service, svc-hass, with svc-hassbox-ssh proving the grant stays narrow) + exit node
- Beryl DNS: AdGuard Home, upstream Quad9 over DoT; plex.direct allowed through rebind protection;
  iCloud Private Relay opted out (mask.icloud.com, mask-h2.icloud.com blocked) so Apple devices
  use the Beryl's DNS
- The laptop may run its own Tailscale or the Mullvad app. Detect both from the routing table
  (the source address and interface the kernel picks for the NAS and for public IPs: 100.64.0.0/10,
  10.64.0.0/10 on a tunnel interface, or any utun/wg/tun interface) and warn loudly: client-side
  tunnels mean results describe the laptop, not the Beryl.
- There is no Mullvad exit node. Mullvad only matters as a laptop app.

## Egress quorum and profiles
- No single third party decides egress. Several public IP echo observers run by distinct operators
  (default: Cloudflare trace, ipify, ifconfig.me; overridable in config) are queried concurrently;
  at least 2 distinct operators must report the same public IP. Disagreement or too few answers is
  warn ("undetermined"), never pass. Private, CGNAT or wrong-family answers are discarded.
- Config `expected_egress`: home | direct, overridable per run with `--expect`. The report records
  whether the expectation came from config, the flag or (router only) GL's exit node setting.
  - home: public IP must equal configured home_ip (an IP literal, never a DNS name)
  - direct: warn that traffic is unprotected
- IPv6: decided from the local routing table first. No v6 route is a pass. With a route, any public
  IPv6 outside home_ipv6_prefix under the home profile is a fail (classic tunnel bypass), and
  observers that cannot answer make it a warn.
- Every pass needs a positive control proving the measurement worked (see each check's doc comment).

## Architecture
- Single Go binary, web UI embedded with go:embed (v1)
- Checks implement one interface, return
  {id, category, scope, status: pass|warn|fail|skip, value, expected, detail, duration_ms}
- Do checks natively in Go (DNS, HTTP, TCP dial, ping). Shell out only to iperf3 and tcpdump,
  and treat missing binaries as skip, not fail.
- Router mode: results as JSON in /tmp (RAM), keep last N runs; push each run home over the tailnet
- Router triggers: WAN up, every 15 min, toggle switch change, "Run now" button
- HTTP server binds ONLY to LAN (192.168.8.1:8088) and the Beryl's Tailscale IP. Never WAN.
  http://transmog/ is GL's nginx forwarding only that name (install.sh adds an /etc/hosts line, which LAN-facing AdGuard reads, + the server block).
- Headline: claims only what a finished run proved for the current setting; the page follows GL's
  exit node setting and the switch live (serve's intent watcher). Direct is never "Protected".
  Only protection problems decide it: each check (or outcome) declares Impact protection or health;
  health problems (a service down, the NAS asleep, slow DNS, the clock) go in the Health block.
- Router deploy: deploy/install.sh (repo or release archive) installs the binary, procd init,
  hotplug and switch scripts, lists them in /etc/sysupgrade.conf, and never overwrites an existing
  router config; `transmog setup` writes the config by discovery. `make release` builds archives.
- Config in config.local.json (gitignored); ship config.local.json.example
- Settings page: anyone on the LAN may read the config (masked like the page); saving needs the router
  admin (root) password via challenge-response (the password and hash never cross the network),
  validates through config.Parse exactly as at startup, keeps config.json.bak, and swaps the config live.
- User services (`services`, checks `svc-<name>`): ping | tcp | http | blocked, same own-gear and
  proof rules as the Plex checks; without Plex the first http service with `contains` is the proof.
  On the router they probe from its LAN address (as a phone would); a "router only" fail means the host
  cannot route replies to the LAN. The Beryl masquerades LAN -> 100.64.0.0/10 on tailscale0 via
  /etc/firewall.user (added 2026-09-25) so hosts without accept-routes (hassbox) still answer.

## Checks (by milestone)
v0 (CLI, run from the Mac on the Beryl's Wi-Fi):
  egress IPv4 vs profile, public IPv6 vs profile, resolver identity (whoami.akamai.net) is
  Quad9/home not hotel, ad domain sinkholed, NAS ping + Plex /identity 200,
  ACL: NAS:32400 reachable (positive control) and every blocked target dropped (timeout; a
  refused connection means the ACL let the packet through, so it is a warn),
  client-tunnel detection (local Tailscale / Mullvad)
v1: serve mode, web UI (cards + history + Run now), browser-side client checks; router: leak-watch
  (conntrack sampled every 10 s between runs), wifi-security (own APs), tailscale-key (expiry),
  dns-adguard fails on a plaintext public upstream
v2: continuous tcpdump on WAN flagging non-Tailscale traffic, iperf3 both directions +
    UDP jitter/loss, latency under load, history push home

## Rules
- Only probe our own gear: the Beryl and the tailnet. Never scan the hotel/upstream network.
- Egress "pass" depends on expected_egress and the exit node state; read state, never assume.
- No secrets, IPs or home addresses committed. Site-specific values live in config.local.json.
- Style: no em dashes in docs, comments or UI copy.
