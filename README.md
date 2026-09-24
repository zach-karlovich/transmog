# transmog

Checks whether a travel router setup is actually protecting you, right now.

transmog runs from a laptop on a travel router's Wi-Fi (a GL.iNet Beryl AX running Tailscale with a
home exit node) and answers four questions with evidence:

- **Where does my traffic come out?** Home, through the exit node, or directly through the hotel.
- **Is anything leaking around the tunnel?** IPv6, DNS, iCloud Private Relay, a laptop-side VPN.
- **Is DNS doing its job?** Encrypted to Quad9 via AdGuard Home, with ads blocked.
- **Can I reach what I need, and only that?** Plex on the home NAS works; everything else is blocked.

It observes and reports. It never changes network settings.

```
  EGRESS
  ✓  egress-ipv4    203.0.113.10
                    traffic exits through home (homepi)
  ✓  egress-ipv6    no IPv6 route

  HOME & TAILNET
  ✓  plex-identity  200, v1.43.3
                    Plex answered with the expected machine identifier
  ✓  acl-blocked    6/6 blocked
                    every target was dropped by the tailnet ACL

  12 passed  ·  0 warnings  ·  0 failed  ·  0 skipped
  ✓ All checks passed
```

## Quick start

Requires Go 1.27+.

```sh
make build
cp config.local.json.example config.local.json && chmod 600 config.local.json
# edit config.local.json: home_ip, nas.host (tailnet IP), nas.plex_machine_id, exit_node.host
./bin/transmog run
```

| Flag | Purpose |
|---|---|
| `--expect home\|direct` | Expected egress for this run (overrides `expected_egress`) |
| `--speed` | Also measure throughput and latency under load (~15 s, ~100 MB) |
| `-v` | Show every detail line, including for passing checks |
| `--config`, `--out`, `--scope` | Config path, report directory, force client/router scope |

Each run prints a report and writes JSON (mode 0600) to `runs/`. Exit code is `0` when nothing
failed, `1` on any failure, `2` on a usage or config error. Color is disabled when output is not a
terminal or `NO_COLOR` is set.

## Status page (`transmog serve`)

`transmog serve` runs the checks every 15 minutes, keeps the last 96 runs (24 hours), and serves a
status page: a one-sentence verdict, checks grouped by section with a history strip of recent runs
(one tick per run, color only for warnings and failures), and buttons to run the checks or a speed
test. A section where everything passed is a single line; one with a problem shows just that check.
Click a section to see every check in it. Checks that only apply elsewhere are not shown. Each
check's detail starts with one sentence on what it does, and the Help panel at the bottom has a short
guide for getting unstuck (the switch, captive portals, no internet, where the logs are).
Results stream in live as each check finishes. Click a tick, or use the arrow keys, to see an older run.

Try it on a laptop:

```sh
make demo               # then open http://127.0.0.1:8088/
```

On the Beryl:

```sh
make deploy-beryl       # BERYL=root@192.168.8.1 by default
```

This installs `/usr/bin/transmog`, `/etc/transmog/config.json` (from `config.local.json`), a procd
service and a WAN hotplug hook, and lists them all in `/etc/sysupgrade.conf`. The page is then at
`http://192.168.8.1:8088/` and on the Beryl's tailnet address, port 8088.

- **Never on the WAN.** It binds only to the LAN address and the Beryl's own tailnet address (added
  once Tailscale is up). Wildcard and public addresses are refused.
- **No login, and safe to open in a browser.** Only known Host headers are answered (this blocks DNS
  rebinding), POST requests need an `X-Transmog: 1` header (this blocks cross-site forgery), and a strict CSP
  means the page loads nothing from anywhere else.
- **Reads the real exit node state.** On the router, the expected egress comes from GL's exit node
  setting (what you asked for, via the GL UI or the side switch), and a mismatch with what tailscaled
  is doing is shown. `--expect` still wins.
- **Runs when it matters.** At start, every `--interval`, when an uplink comes up
  (`/etc/init.d/transmog kick`), and from the page. A speed test can run at most once every 2
  minutes, because each one uses 50 to 150 MB of data.
- **History lives in RAM** (`/tmp/transmog`): it survives a service restart, not a reboot, and
  never wears the flash.
- **Changes are journaled on flash** (`/etc/transmog/journal.log`, capped at about 32 KB). This is
  the only thing kept across a reboot, because it is the evidence you need after an outage: syslog and
  run history live in RAM and vanish when the router restarts. A watcher samples the tunnel and uplink
  every 10 seconds (local reads, no traffic) and records only transitions that hold for two samples:
  tunnel down or up, uplink changed, exit node switched, verdict changed, router started. Full run
  history is deliberately not persisted.
- **Cheap to run.** Measured on the Beryl: about 0.25 s of CPU and 45 to 60 KB of traffic per run
  (about 5 MB a day at the default 15 minutes), 15 MB of RAM, a 7.5 MB binary. The IPv4 egress and
  clock checks share one round of requests. Raise `--interval` if data is metered.

### Side switch and kill switch

The install points the Beryl's side switch at `/etc/gl-switch.d/transmog.sh`:

- **Away from the dot (normal):** exit node on, traffic exits at home.
- **Toward the dot:** exit node off, traffic goes direct. Use it only to get through a hotel captive
  portal, then flip back.

GL's firmware fails open: it marks LAN traffic so that, whenever Tailscale's rules are missing
(every WAN reconnect restarts Tailscale), the traffic leaves through the hotel. HTTPS content stays
encrypted, but the hotel sees which sites LAN devices reach. By default transmog reports this
instead of blocking it: `fail-closed` warns about the exposure and `lan-leak` fails when it catches
traffic leaving that way.

Strict mode is opt-in with `"kill_switch": true`: while an exit node is set, a blackhole rule for
each LAN bridge (priority 5299, between Tailscale's rules and GL's) drops that traffic instead. The
cost is no internet at all while Tailscale is down or restarting, which looks like broken Wi-Fi.
`transmog serve` keeps the rule in step with the exit node setting; with the option off it removes
any it finds.

To prove it with real traffic, run this on the router while browsing on a LAN device. It stops
Tailscale for 20 seconds and reports any LAN connection that leaves through the WAN:

```sh
ssh root@192.168.8.1 transmog failtest
```

| Flag | Purpose |
|---|---|
| `--listen addr:port` | Address to serve on, repeatable (default: LAN + tailnet on the router, 127.0.0.1 elsewhere) |
| `--interval 15m` | Time between scheduled runs |
| `--keep 96` | Runs kept |
| `--config`, `--out`, `--scope`, `--expect` | As for `run` |

## Checks

| Check | A pass means |
|---|---|
| `captive-portal` | (router) Apple's and Google's connectivity checks answer untouched through the uplink. Behind a portal, checks that need the internet skip at once and the page says how to log in |
| `clock` | Two operators' HTTPS Date headers agree with the local clock within a minute (the Beryl has no battery clock, and TLS breaks when it is off) |
| `on-beryl` | The default gateway is your router (IP and pinned MAC) |
| `client-tunnel` | The laptop's own VPN or Tailscale is not carrying the test traffic |
| `egress-ipv4` | At least two independent IP echo services agree on the expected public IP |
| `egress-udp` | Two of three STUN operators (Google, Cloudflare, Twilio) see UDP leave from the same expected address, so QUIC and WebRTC take the tunnel too |
| `egress-ipv6` | No IPv6 route exists, or IPv6 exits inside the home prefix |
| `fail-closed` | (router) LAN traffic is in the tunnel, and is dropped if Tailscale's rules vanish (warns when the kill switch is off) |
| `lan-leak` | (router) No active LAN connection leaves through the WAN, from the connection table |
| `dns-path` | The configured DNS server is the router |
| `dns-resolver` | The upstream recursive resolver is an expected one (Quad9) |
| `dns-sinkhole` | Ad domains are blocked, after a control domain proves DNS works |
| `private-relay` | The network opts out of iCloud Private Relay, so Apple devices use its DNS |
| `plex-direct` | `plex.direct` names resolve, so Plex can connect directly instead of relaying |
| `nas-ping` | The NAS answers (method reported: ICMP or TCP) |
| `plex-identity` | Plex answers with the pinned machine identifier |
| `acl-blocked` | Known services on home gear time out, proving the tailnet ACL drops them; on the router every other online tailnet device is added automatically |
| `tailnet-routes` | (router) The hotel's subnet, which GL advertises, is not approved in the tailnet |
| `wan-exposure` | (router) No service on the Beryl and no port forward is open to the hotel network, per the firewall config |
| `wan-identity` | (router) The uplink MAC is randomized and DHCP does not announce the device model (privacy: warns, never fails) |
| `remote-access` | (router) GL's cloud management and remote terminal are off; SSH password logins are noted |
| `speed` | Throughput is enough for 4K (opt-in) |

## Design principles

- **No pass without a positive control.** If a check cannot prove its own measurement worked (a
  captive portal answering NXDOMAIN for everything, observers that disagree), the result is a
  warning, never a pass.
- **Only probe our own gear.** Targets must be tailnet addresses or the router. At run time, nothing
  beyond a single Plex identity request is sent until that identity matches the pinned server.
- **No single third party decides egress.** A quorum of independent operators must agree.
- **Small and static.** One CGO-free binary, standard library plus `golang.org/x/net` and
  `golang.org/x/sys`, pinned.

## Building

```sh
make test               # vet (darwin + linux/arm64), gofmt, go test -race
make build              # host
make build-linux-amd64
make build-beryl        # linux/arm64 for the GL-MT3000
```

Works with macOS's GNU make 3.81.

## Status

- **v0 (done):** CLI checks from a laptop.
- **v1 (in progress):** `transmog serve` with the status page, scheduled checks and run history
  (done, deployed); hardware switch script, kill switch and leak audit (done); captive portal
  gate; browser-side client checks.
- **v2:** continuous capture flagging non-tunnel traffic, iperf3 against home gear.
