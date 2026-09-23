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

## Checks

| Check | A pass means |
|---|---|
| `on-beryl` | The default gateway is your router (IP and pinned MAC) |
| `client-tunnel` | The laptop's own VPN or Tailscale is not carrying the test traffic |
| `egress-ipv4` | At least two independent IP echo services agree on the expected public IP |
| `egress-ipv6` | No IPv6 route exists, or IPv6 exits inside the home prefix |
| `dns-path` | The configured DNS server is the router |
| `dns-resolver` | The upstream recursive resolver is an expected one (Quad9) |
| `dns-sinkhole` | Ad domains are blocked, after a control domain proves DNS works |
| `private-relay` | The network opts out of iCloud Private Relay, so Apple devices use its DNS |
| `plex-direct` | `plex.direct` names resolve, so Plex can connect directly instead of relaying |
| `nas-ping` | The NAS answers (method reported: ICMP or TCP) |
| `plex-identity` | Plex answers with the pinned machine identifier |
| `acl-blocked` | Known services on home gear time out, proving the tailnet ACL drops them |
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
- **v1:** runs on the router itself with a status page, scheduled checks, and run history.
- **v2:** continuous capture flagging non-tunnel traffic, iperf3 against home gear.
