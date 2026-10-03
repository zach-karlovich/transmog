# transmog

Network/security/privacy validation for a GL.iNet Beryl AX travel router (SSID `your-wifi`).
Runs on the router as an agent (`serve`) and from a laptop on its LAN (`run`). User docs:
[README](README.md), [docs/checks.md](docs/checks.md), [docs/configuration.md](docs/configuration.md),
[docs/reference.md](docs/reference.md) (commands, page, building).

## Platform constraints
- Must build and run on macOS arm64 and Linux amd64; deploys to linux/arm64 (GL fw 4.x, OpenWrt,
  512 MB RAM, limited flash). Keep the binary small, no opkg dependencies, CGO_ENABLED=0 everywhere.
- Makefile must work with macOS's GNU make 3.81 (no .ONESHELL or newer features). Shell scripts are
  POSIX sh: no bash 4 features, no `sed -i`, no GNU-only flags.
- Discover routes, interfaces and addresses natively in Go (internal/platform, file build tags),
  never by parsing `route`/`ip` output. Do checks natively too; shell out only to iperf3 and
  tcpdump, and a missing binary is skip, not fail.
- ICMP: unprivileged ("udp" ping) on darwin, privileged as root on the router, TCP-connect fallback.
  Report which method was used.

## Rules
- Only probe our own gear: the Beryl and the tailnet. Never scan the hotel/upstream network. Every
  probe beyond one Plex /identity request waits until the identity matches plex_machine_id, because
  routing through the Beryl alone does not prove the path reaches home.
- No pass without a positive control proving the measurement worked. Otherwise warn.
- Egress quorum: at least 2 distinct operators must report the same public IP. Disagreement or too
  few answers is warn ("undetermined"), never pass. Discard private, CGNAT and wrong-family answers.
  home_ip is an IP literal, never a DNS name.
- IPv6: decide from the local routing table first. No v6 route is a pass; public IPv6 outside
  home_ipv6_prefix under the home profile is a fail (tunnel bypass).
- ACL check: a blocked target must time out. A refused connection means the ACL let the packet
  through, so it is a warn.
- Egress "pass" depends on the expected profile and exit node state; read state, never assume.
  Router mode takes the expected profile from GL's exit node setting (the user's intent), not from
  tailscaled, and reads the side switch from GPIO.
- Headline claims only what a finished run proved for the current setting; direct is never
  "Protected". Each check declares Impact protection or health; only protection decides the headline.
- Report, don't block. The kill switch is opt-in (`kill_switch`, default false) because it cut all
  internet during a live tunnel outage on 2026-09-24. Nothing that can cut internet happens silently.
- The HTTP server binds only to the LAN (192.168.8.1:8088) and the Beryl's Tailscale IP. Never WAN.
- Settings saves use challenge-response with the router admin password; the password and its hash
  never cross the network.
- install.sh never overwrites an existing router config.
- No secrets, IPs or home addresses committed. Site-specific values live in config.local.json
  (gitignored).
- Style: no em dashes in docs, comments or UI copy.

## Gotchas (setup being validated)
- GL fw 4.8.1 fails open: it marks LAN packets 0x8000 and rule 6000 sends them to main once
  Tailscale's rules are gone. The kill switch (blackhole per br-* at priority 5299) closes it.
- The Beryl masquerades LAN -> 100.64.0.0/10 on tailscale0 via /etc/firewall.user (added by hand
  2026-09-25, not by install.sh) so hosts without accept-routes (hassbox) still answer.
- Tailscale ACL intent: the Beryl (tagged) may reach only NAS:32400, hassbox:8123 and the exit node.
- The laptop may run its own Tailscale or the Mullvad app; results then describe the laptop, not the
  Beryl, so detect and warn loudly. There is no Mullvad exit node.

## Not built yet
- Continuous tcpdump on WAN flagging non-Tailscale traffic; pushing run history home over the tailnet.
