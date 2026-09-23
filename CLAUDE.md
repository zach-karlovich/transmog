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
- Exit node (home Pi "homepi") toggled by the Beryl's hardware switch
- Home Plex on a Synology NAS, reached over the tailnet on :32400
- Beryl is a tagged node; ACL should allow only NAS:32400 + exit node
- Beryl DNS: AdGuard Home, upstream Quad9 over DoT; plex.direct whitelisted for rebind
- The laptop may run its own Tailscale or the Mullvad app. Detect both (a 100.64.0.0/10 address
  on a local interface; Mullvad via the egress oracle) and warn loudly: client-side tunnels mean
  results describe the laptop, not the Beryl.

## Egress oracle and profiles
- Primary: https://am.i.mullvad.net/json (ip, ISP/organization, mullvad_exit_ip). Verify field
  names against a live response. Fallback: https://ifconfig.me for IPv4.
- Config `expected_egress`: home | mullvad | direct
  - home: public IP must equal configured home IP
  - mullvad: mullvad_exit_ip must be true
  - direct: report ISP, pass with a warn that traffic is unprotected
- IPv6: any public IPv6 that does not match the expected profile is a fail (classic tunnel bypass).

## Architecture
- Single Go binary, web UI embedded with go:embed (v1)
- Checks implement one interface, return
  {id, category, scope, status: pass|warn|fail|skip, value, expected, detail, duration_ms}
- Do checks natively in Go (DNS, HTTP, TCP dial, ping). Shell out only to iperf3 and tcpdump,
  and treat missing binaries as skip, not fail.
- Router mode: results as JSON in /tmp (RAM), keep last N runs; push each run home over the tailnet
- Router triggers: WAN up, every 15 min, toggle switch change, "Run now" button
- HTTP server binds ONLY to LAN (192.168.8.1:8088) and the Beryl's Tailscale IP. Never WAN.
- Router deploy: scp to /usr/bin/transmog, procd init script in deploy/, add binary + config
  to /etc/sysupgrade.conf
- Config in config.local.json (gitignored); ship config.local.json.example

## Checks (by milestone)
v0 (CLI, run from the Mac on the Beryl's Wi-Fi):
  egress IPv4 vs profile, public IPv6 vs profile, resolver identity (whoami.akamai.net) is
  Quad9/home not hotel, ad domain sinkholed, NAS ping + Plex /identity 200,
  ACL: NAS:32400 reachable and every configured blocked target refused,
  client-tunnel detection (local Tailscale / Mullvad)
v1: serve mode, web UI (cards + history + Run now), browser-side client checks
v2: continuous tcpdump on WAN flagging non-Tailscale traffic, iperf3 both directions +
    UDP jitter/loss, latency under load, history push home

## Rules
- Only probe our own gear: the Beryl and the tailnet. Never scan the hotel/upstream network.
- Egress "pass" depends on expected_egress and the exit node state; read state, never assume.
- No secrets, IPs or home addresses committed. Site-specific values live in config.local.json.
- Style: no em dashes in docs, comments or UI copy.
