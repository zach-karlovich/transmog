# transmog

Checks whether a travel router is actually protecting you, right now.

transmog runs on a GL.iNet travel router that sends your traffic home over Tailscale (an exit node at
home), and answers four questions with evidence:

- **Where does my traffic come out?** Home through the exit node, or directly through the hotel.
- **Is anything leaking around the tunnel?** IPv6, UDP, DNS, iCloud Private Relay, a Tailscale
  restart, a laptop's own VPN.
- **Is DNS doing its job?** Answered by the resolver you chose, with ads blocked.
- **Can the router reach what it needs, and only that?** Plex on the home NAS works; every other
  tailnet device is blocked by the ACL.

It shows the answers on a status page served by the router, and prints them from the command line.
It changes only two things, both on request: the exit node, when you flip the side switch, and an
optional kill switch rule.

```
  TUNNEL
  ✓  egress-ipv4     203.0.113.10
  ✓  egress-udp      203.0.113.10
  ✓  fail-closed     in tunnel (kill switch off)
  ✓  lan-leak        0 of 11 flows via WAN

  19 passed  ·  0 warnings  ·  0 failed  ·  3 skipped
  ✓ All checks passed
```

## Set up a new router

**Requirements:** a GL.iNet router on firmware 4.x with an arm64 CPU (Beryl AX GL-MT3000 is verified;
Flint 2 and Slate AX class models should work, and the `firmware` check says when a model is not yet
verified). Tailscale signed in on the router, and an exit node at home offering itself. AdGuard Home
and a Plex NAS are optional; their checks skip without them.

1. **Join the router's Wi-Fi** from a laptop and make sure `ssh root@192.168.8.1` works (set the admin
   password in the GL UI first; it is also the SSH password).
2. **Turn on the exit node** in the GL UI (Applications, Tailscale, Custom Exit Node), so setup can
   measure your home IP.
3. **Install** from an unpacked release (or `make deploy-beryl` from the repository):

   ```sh
   sh install.sh root@192.168.8.1
   ```

   On a first install this runs `transmog setup` on the router, which finds the router's address and
   MAC, the exit node, your home IP and the NAS, and asks you to confirm each.
4. **Open** `http://192.168.8.1:8088/`. Everything should pass. If something does not, click it: each
   check explains itself, and the Help link in the header has a short guide.
5. **Optional:** on a router you lend to someone, add `"page": {"mask_ips": true}` to
   `/etc/transmog/config.json` so the page shows public addresses as `203.0.x.x`.

To change the config later, run `transmog setup` on the router again (it starts from the current
values). To remove transmog: `sh install.sh --uninstall root@192.168.8.1` (keeps `/etc/transmog`).

## Using it

**The side switch** (on models that have one):

- **Away from the dot (normal):** exit node on, traffic exits at home.
- **Toward the dot:** exit node off, traffic goes direct. Use it to get through a hotel login page,
  then flip back.

**At a hotel login page** the page says "Not protected yet: captive portal". Flip toward the dot, open
any `http://` page on a device to get the login screen, log in, flip back. Checks resume on their own.

**No internet at all:** flip toward the dot. If pages then load, the tunnel (Tailscale or the exit
node) is the problem; if not, the hotel link is. "Recent changes" on the page shows when the tunnel
dropped, even across a reboot.

**Commands** (over `ssh root@<router>`):

| Command | What it does |
|---|---|
| `transmog run -v` | Run every check now and print all details |
| `transmog setup` | Create or update the config by discovery |
| `transmog failtest` | Stop Tailscale for 20 s while you browse, and report any traffic that leaks |
| `transmog killswitch` | Apply the kill switch setting from the config |
| `/etc/init.d/transmog kick` | Ask the service for a run now (`restart` restarts it) |
| `logread -e transmog` | The service log since the last boot |
| `cat /etc/transmog/journal.log` | Recent changes, kept across reboots |

## Leaks when Tailscale restarts, and the kill switch

GL's firmware fails open: it marks LAN traffic so that, whenever Tailscale's routing rules are missing
(GL restarts Tailscale on every WAN reconnect), the traffic uses the hotel link. HTTPS content stays
encrypted, but the hotel sees which sites LAN devices reach. By default transmog reports this rather
than blocking it: `fail-closed` explains the exposure and `lan-leak` fails when it catches traffic
leaving that way.

Strict mode is opt-in with `"kill_switch": true`: while an exit node is set, a blackhole rule for each
LAN bridge (priority 5299, between Tailscale's rules and GL's) drops that traffic instead. The cost is
no internet at all while Tailscale is down or restarting, which looks like broken Wi-Fi. `transmog
serve` keeps the rule in step with the exit node setting and removes it when the option is off.
`transmog failtest` proves either behavior with live traffic.

## The status page

`transmog serve` (installed as a procd service) runs the checks every 15 minutes, keeps the last 96
runs, and serves the page on the router's LAN address and its tailnet address, port 8088. Under the
headline, a row of vitals: expected egress, the uplink (Wi-Fi name, band, signal), exit IP, resolver,
home latency and the last speed. Each section is one row with its history strip; a section with a
problem opens to show that check. Click a section, then a check, for what it saw and what a pass
needs. Strips are drawn on a true time axis (the last 24 hours), so a burst of manual runs does not
crowd out the day. The browser tab icon and title show the verdict.

**Speed** draws each result as a bar against what streaming needs (the 1080p and 4K marks from the
config) and latency as idle time plus what load adds, with a mark where video starts to stutter.
Every test records the network it ran on and whether traffic went through home, and the last 48 tests
are kept apart from run history so the trend survives.

**Settings** (`#settings`) shows the running config as a form, masked like the page. Anyone on the LAN
can read it; changing it needs the router's admin password (root's, the same as the GL admin page).
The password never crosses the network: the page answers a one-time challenge with a hash of it. Five
wrong attempts lock sign-in for five minutes, and every sign-in and save lands in Recent changes. A
save is validated exactly as at startup (nothing invalid is written), the previous file is kept as
`config.json.bak` for one-click restore, and the service switches to the new config without a
restart. Turning on the kill switch asks for confirmation first.

- **Never on the WAN.** It binds only to the LAN address and the router's tailnet address. Wildcard
  and public addresses are refused.
- **Safe in a browser.** Only known Host headers are answered (blocks DNS rebinding),
  POST requests need an `X-Transmog: 1` header (blocks cross-site forgery), and a strict CSP means the
  page loads nothing from anywhere else. Anyone on the LAN can read it; see `page.mask_ips`.
- **Reads the real exit node state.** On the router the expected egress comes from GL's exit node
  setting (what you asked for, via the GL UI or the switch), and a mismatch with what Tailscale is
  doing is shown.
- **Runs when it matters.** At start, every 15 minutes, when an uplink comes up, when the tunnel or the
  exit node setting changes, every 30 s while a captive portal blocks, and from the page.
- **Cheap.** Measured on a Beryl AX: about 0.25 s of CPU and 45 to 60 KB of traffic per run (about
  5 MB a day), 15 MB of RAM, a 7.5 MB binary. Raise `--interval` if data is metered.
- **History in RAM, changes on flash.** Run history lives in `/tmp/transmog` and does not survive a
  reboot. Only the change journal (`/etc/transmog/journal.log`, capped at about 32 KB) does, because
  it is the evidence you need after an outage: tunnel down or up, uplink changed, exit node switched,
  verdict changed, router started. A watcher samples the tunnel every 10 s with local reads only.

| Flag | Purpose |
|---|---|
| `--listen addr:port` | Address to serve on, repeatable |
| `--interval 15m` | Time between scheduled runs |
| `--keep 96` | Runs kept |
| `--journal path` | Change journal (default `/etc/transmog/journal.log` on the router) |
| `--config`, `--out`, `--scope`, `--expect` | As for `run` |

## From a laptop

`transmog run` also works on a laptop joined to the router's Wi-Fi, adding checks only a client can
make (its gateway is the router, its own VPN is not in the way, its DNS goes to the router).

```sh
make build
scp -O root@192.168.8.1:/etc/transmog/config.json config.local.json   # reuse the router's config
./bin/transmog run --config config.local.json
```

| Flag | Purpose |
|---|---|
| `--expect home\|direct` | Expected egress for this run (a laptop cannot see the switch) |
| `--speed` | Also measure throughput and latency under load (about 15 s, 50 to 150 MB) |
| `-v` | Every detail line, and checks that only apply on the router |
| `--config`, `--out`, `--scope` | Config path, report directory, force client/router scope |

Exit code is `0` when nothing failed, `1` on any failure, `2` on a usage or config error.

## Checks

| Check | A pass means |
|---|---|
| `captive-portal` | (router) Apple's and Google's connectivity checks answer untouched through the uplink. Behind a portal, checks that need the internet pause |
| `clock` | Two operators' HTTPS Date headers agree with the local clock within a minute |
| `on-beryl` | (laptop) The default gateway is the travel router (IP and pinned MAC) |
| `client-tunnel` | (laptop) The laptop's own VPN or Tailscale is not carrying the test traffic |
| `egress-ipv4` | Two of three IP echo services agree on the expected public IP |
| `egress-udp` | Two of three STUN servers see UDP leave from the same expected address (QUIC, video calls) |
| `egress-ipv6` | No IPv6 route exists, or IPv6 exits inside the home prefix |
| `fail-closed` | (router) LAN traffic is in the tunnel; explains what happens if Tailscale's rules vanish |
| `lan-leak` | (router) No active LAN connection leaves through the WAN, from the connection table |
| `dns-path` | (laptop) The configured DNS server is the router |
| `dns-resolver` | The far-end resolver is one you expect (`dns.resolver_cidrs`, default Quad9) |
| `dns-sinkhole` | Ad domains are blocked, after a control domain proves DNS works |
| `private-relay` | iCloud Private Relay is opted out, so Apple devices use the router's DNS |
| `plex-direct` | `plex.direct` names resolve, so Plex connects directly instead of relaying |
| `nas-ping` | The NAS answers (method reported: ICMP or TCP) |
| `plex-identity` | Plex answers with the pinned machine identifier |
| `acl-blocked` | Known services on home gear, and every other online tailnet device, time out |
| `svc-<name>` | Your own services (see below) answer, or stay blocked, as configured |
| `tailnet-routes` | (router) The hotel's subnet, which GL advertises, is not approved in the tailnet |
| `wan-exposure` | (router) No service and no port forward is open to the hotel network |
| `wan-identity` | (router) The uplink MAC is randomized and DHCP does not announce the model |
| `remote-access` | (router) GL's cloud management and remote terminal are off |
| `firmware` | (router) The model and firmware are ones transmog was verified on |
| `speed` | Throughput is enough for 4K (opt-in) |

### Your own services

Beyond Plex, `services` in the config (or **Your services** in Settings) lists your own gear to check
on every run. Four probes:

| Probe | Fields | A pass means |
|---|---|---|
| `ping` | host | It answers a ping (method reported) |
| `tcp` | host, port | The port accepts a connection |
| `http` | host, port, path, status, contains, https | The page answers with that status (200 by default), and the text when set |
| `blocked` | host, port | The tailnet ACL drops the port; needs a `tcp` or `http` service on the same host as its positive control |

The same rules as every other probe apply, and the config refuses anything else: hosts are IP
literals on the tailnet, the router, or inside a subnet route the Plex server shares. Every probe
waits until the path is proven to reach home, by Plex's machine ID, or without Plex by the first
`http` service with a `contains` text. A port listed as an open service is dropped from the
must-be-blocked lists, so your own config never produces a false failure. The router must be allowed
to reach each service in your tailnet policy, for example
`{"src": ["tag:beryl"], "dst": ["hassbox"], "ip": ["tcp:8123"]}`.

On the router, service probes are sent from its LAN address, the way a phone's request arrives. A
tailnet host that does not accept the router's subnet route answers the router but not its LAN; the
check then fails as "router only". The fix is one NAT rule on the router, so LAN devices reach tailnet
addresses from the router's tailnet address (internet traffic through the exit node is untouched, and
the tailnet policy still decides what is reachable). Add it to `/etc/firewall.user`, which firmware
upgrades keep:

    iptables -t nat -C postrouting_rule -s 192.168.8.0/24 -d 100.64.0.0/10 -o tailscale0 -j MASQUERADE 2>/dev/null ||
      iptables -t nat -A postrouting_rule -s 192.168.8.0/24 -d 100.64.0.0/10 -o tailscale0 -j MASQUERADE

## Design principles

- **No pass without a positive control.** If a check cannot prove its own measurement worked, the
  result is a warning, never a pass.
- **Only probe our own gear.** Targets must be tailnet addresses or the router. Nothing beyond a single
  Plex identity request is sent until that identity matches the pinned server.
- **No single third party decides egress.** A quorum of independent operators must agree.
- **Report, do not block, unless asked.** The kill switch is opt-in; changes that can cut the internet
  are never made silently.
- **Small and static.** One CGO-free binary, standard library plus `golang.org/x/net` and
  `golang.org/x/sys`, pinned.

## Building

```sh
make test               # vet (darwin + linux/arm64), gofmt, go test -race
make build              # host
make build-beryl        # linux/arm64 for GL routers
make deploy-beryl       # build and install on BERYL=root@192.168.8.1
make release            # dist/release: archives per architecture + SHA256SUMS
```

Requires Go 1.27+. Works with macOS's GNU make 3.81. Changes are listed in CHANGELOG.md.

## License

MIT, see LICENSE.
