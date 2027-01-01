# transmog

Network, security and privacy checks for a travel router. Built for GL.iNet routers on firmware 4.x
(OpenWrt underneath), and it also runs on other OpenWrt routers and on a laptop. It runs on the router
as an agent (`serve`) and from a laptop on its LAN (`run`). A tunnel is optional: with no config and
no Tailscale it still runs and reports on the router's own security settings; a Tailscale exit
node at home, or the router's own WireGuard client pointed at home, enables the tunnel checks.

User docs: [README](README.md), [docs/checks.md](docs/checks.md),
[docs/configuration.md](docs/configuration.md), [docs/reference.md](docs/reference.md) (commands,
page, building), [docs/privacy.md](docs/privacy.md) (what transmog contacts and stores).

Your own setup notes (hostnames, addresses, dated incidents) go in `CLAUDE.local.md` at the repo
root. It is gitignored and never committed.

## Platform constraints
- Must build and run on macOS arm64 and Linux amd64; deploys to linux/arm64 and other OpenWrt
  architectures (small routers: around 512 MB RAM, limited flash). Keep the binary small, no opkg
  dependencies, CGO_ENABLED=0 everywhere.
- Makefile must work with macOS's GNU make 3.81 (no .ONESHELL or newer features). Shell scripts are
  POSIX sh: no bash 4 features, no `sed -i`, no GNU-only flags.
- Discover routes, interfaces and addresses natively in Go (internal/platform, file build tags),
  never by parsing `route`/`ip` output. Do checks natively too: the binary does not shell out
  (there is no os/exec in the Go code). If a future check needs an external tool, a missing binary
  is a skip, not a fail.
- ICMP: unprivileged ("udp" ping) on darwin, privileged as root on the router, TCP-connect fallback.
  Report which method was used.

## Profiles
`expected_egress` is `home`, `direct`, `none`, or empty (auto, the default).
- `home`: traffic should exit at home through a Tailscale exit node or the router's WireGuard
  client; egress must equal `home_ip`.
- `direct`: a tunnel exists but it is off (the exit node, or the WireGuard client).
- `none`: no tunnel is expected. Tunnel checks skip with a reason; the router's security settings
  are still checked and the observed public IP is still reported.
- Auto resolves on every run: the GL exit node setting (the user's intent) wins, then tailscaled's
  state, then `none` when there is neither. On the router, a tunnel that is off while the config
  describes one (`home_ip`, `exit_node.host` or `nas.host`) is `direct`, never `none`. The report
  carries the resolved profile and its source; the intent watcher and leak-watch follow the same
  resolution.
- With no exit node set or in use, the router's WireGuard client is the tunnel, by the same rule:
  its on/off setting is the intent (GL's `route_policy`, or a stock OpenWrt `wireguard` interface
  that routes all IPv4). On is `home` through that tunnel, off (with Tailscale off too) is `direct`.
  Any other VPN (OpenVPN, a split tunnel, GL firmware before 4.8, several GL clients on at once, or
  LAN traffic routed into some other tunnel while the client is on) is named and "Not verified",
  never checked.

## Rules
- Only probe your own gear: the router and the tailnet. Never scan the upstream (hotel, cafe)
  network. Every tailnet probe beyond the single proof request (Plex `/identity`, or the first
  `http` service on a tailnet address with `contains` set; never one on the router itself) waits
  until the proof matches, because routing through the router alone does not prove the path
  reaches home. Without a pinned proof those probes skip.
- Probe targets must be tailnet addresses, inside `tailnet_routes`, or the router itself.
- No pass without a positive control proving the measurement worked. Otherwise warn.
- Egress quorum: at least 2 distinct operators must report the same public IP. Disagreement or too
  few answers is warn ("undetermined"), never pass. Discard private, CGNAT and wrong-family answers.
  `home_ip` is an IP literal, never a DNS name.
- IPv6: decide from the local routing table first. No v6 route is a pass; public IPv6 outside
  `home_ipv6_prefix` under the home profile is a fail (tunnel bypass).
- ACL check: a blocked target must time out. A refused connection means the ACL let the packet
  through, so it is a warn.
- Egress "pass" depends on the expected profile and exit node state; read state, never assume.
  On a GL router the expected profile comes from GL's exit node setting (the user's intent), not
  from tailscaled, and the side switch is read from GPIO.
- The headline (verdict) is computed in Go and claims only what a finished run proved for the
  current setting. Direct and none are never "Protected"; `home` without `home_ip` is "Not
  verified". Each check declares Impact protection or health; only protection decides the headline.
- Report, don't block. The kill switch is opt-in (`kill_switch`, default false) because it cuts all
  internet during a tunnel outage. Nothing that can cut internet happens silently.
- Missing or broken config never stops `serve`: it runs with defaults and shows the errors on the
  page.
- The HTTP server binds only to the router's LAN address and its Tailscale address (port 8088).
  Never the WAN.
- Settings saves use challenge-response with the router admin password; the password and its hash
  never cross the network.
- install.sh never overwrites an existing router config unless CONFIG= is given explicitly, and
  then it keeps a backup (config.json.bak) and says so. The Makefile never sets CONFIG.
- No secrets, real IPs, MACs, hostnames or home addresses committed, in code, tests, docs, commit
  messages or screenshots. Site-specific values live in `config.local.json` (gitignored). Use
  documentation values: 203.0.113.x and 198.51.100.x for public addresses, 100.64.0.x for the
  tailnet, 192.168.50.x for a home LAN, 10.20.0.x for an upstream network, `aa:bb:cc:dd:ee:ff` for
  MACs. `.gitleaks.toml` allows exactly these.
- Style: professional and light, written for a stranger. No emojis, no em dashes, and no en dashes
  in prose, in docs, comments, UI copy or commit messages.

- Through a WireGuard tunnel the egress probes are bound to its interface (SO_BINDTODEVICE): GL
  keeps the router's own traffic out of its VPN client, and a bound probe cannot leave another way.
  The claim is then "traffic sent into the tunnel exits at home"; that LAN traffic is sent into it
  is fail-closed's and lan-leak's to show.
- WireGuard state is read from the kernel over netlink. Never read, store, print or log a private
  or preshared key, and never print `/etc/config/wireguard` or `network` values.

## Gotchas (GL firmware and Tailscale)
- GL firmware fails open (seen on 4.8.x): it marks LAN packets 0x8000 and ip rule 6000 sends them
  to the main table once Tailscale's rules are gone, for example while Tailscale restarts on an
  uplink reconnect. The kill switch (a blackhole rule per br-* at priority 5299) closes it.
- A tailnet host that does not accept subnet routes answers the router but not devices on its LAN.
  Masquerading LAN to 100.64.0.0/10 on tailscale0 fixes it (docs/configuration.md); install.sh does
  not add it.
- The router's tailnet identity should be tagged and allowed to reach only the services you check
  and the exit node. Every other online peer's SSH port is treated as must-be-blocked.
- A laptop may run its own Tailscale or VPN app; results then describe the laptop, not the router,
  so detect it and warn loudly.
- GL's VPN client (4.8.x): the firewall marks traffic for a tunnel (0x1000 for wgclient1 and up,
  0xa000 for ovpnclient1 and up, mask 0xf000; 0x8000 means "keep out of the VPN"), a rule at
  priority 6000 looks the mark up in the tunnel's own table, and that table keeps a blackhole
  default at metric 254 behind the tunnel's route. "Block Non-VPN Traffic" off means GL stops
  marking when the tunnel drops, which no routing table shows: read the setting.
- Stock OpenWrt gives a full-tunnel WireGuard interface the main table's default route and leaves
  the uplink one host route to the endpoint. The router's own traffic then rides the tunnel, and
  nothing can be sent around it without changing the routing.

## Not built yet
- Continuous WAN capture flagging traffic outside the tunnel; pushing run history home over the
  tailnet.
