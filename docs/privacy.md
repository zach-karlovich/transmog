# What transmog contacts and stores

transmog checks your network by talking to a short list of public services, your router and, if you
set one up, your own tailnet. This page lists every one of them, when it is contacted and why, and
what transmog keeps on the device.

**The short version:** nothing is sent to the author, and there is no telemetry, no analytics, no
update check and no crash reporting. The public services below see what any web request shows them
(your public IP address and the time) and a User-Agent of `transmog`.

## When it runs

A *run* is one pass of all the checks. `transmog serve` (the router agent) runs at start, every 15
minutes, when the uplink, the tunnel or the exit node setting changes, after a settings save, 30
seconds after any run that found a login page in the way or no internet on the uplink, and when
someone presses Run checks on the page. `transmog run` on a laptop runs once.

On a computer of its own (no travel router in its settings), a run contacts only the public
services in the next two sections: the two login-page probes, the IPv4 echo services, the IPv6
ones when there is an IPv6 route, the three STUN servers, and the `whoami.akamai.net` lookup. The
ad and Private Relay names are looked up only with `dns.expect_filtered`. It contacts no router
and no tailnet device, and sends no load test. `transmog setup` there makes the echo requests and
the `whoami.akamai.net` lookup once, before it asks anything, and the first run says so before it
offers setup. `transmog help privacy` prints this list from the values the checks use.

## Public services, on every run

| Destination | What is sent | Why |
|---|---|---|
| `http://captive.apple.com/hotspot-detect.html` | One plain HTTP GET | Detects a login page (captive portal). On the router it leaves outside the tunnel on purpose, because the login page lives on the local network. |
| `http://connectivitycheck.gstatic.com/generate_204` | One plain HTTP GET | Same, from a second operator. |
| `https://www.cloudflare.com/cdn-cgi/trace` | One HTTPS GET over IPv4 | Reports your public IPv4 address (egress quorum). The `Date` header also checks the clock. |
| `https://api.ipify.org` | One HTTPS GET over IPv4 | Same, second operator. |
| `https://ifconfig.me/ip` | One HTTPS GET over IPv4 | Same, third operator. |
| `https://www.cloudflare.com/cdn-cgi/trace`, `https://api6.ipify.org`, `https://ifconfig.me/ip` | One HTTPS GET each over IPv6 | Reports your public IPv6 address. Only when the device has an IPv6 route; with no route nothing is sent. |
| `stun.l.google.com:19302`, `stun.cloudflare.com:3478`, `global.stun.twilio.com:3478` | One STUN binding request each (UDP, a few bytes) | Reports the public address UDP leaves from (QUIC, video calls). |

At least two operators must agree before transmog trusts an answer, so no single service decides
what your public IP is.

## DNS lookups, on every run

These go to your router's resolver (and, on a laptop, also to the laptop's own resolver), and from
there to whatever upstream resolver the router uses. They show up in that resolver's logs like any
other lookup.

**On the router, the first row below is the exception.** The names of the services transmog
connects to (the connectivity checks, the IP echo services and the STUN servers) are looked up
through the router's own system resolver (`/etc/resolv.conf`), not through AdGuard Home. On GL
firmware that can be the DNS server the upstream network handed out. When it is, that server
sees those names in plain DNS on every run, and the same short list of names on a schedule can
mark a device as running transmog. The connectivity check needs that resolver, because it has to
work before a login page lets anything else out; the other services share it.

| Name | Why |
|---|---|
| The hostnames of the services above | To connect to them. |
| `whoami.akamai.net`, then a reverse (PTR) lookup of the address it returns | Identifies which resolver answers your queries (`dns-resolver`). |
| `dns.ad_domains` (default `doubleclick.net`, `pagead2.googlesyndication.com`) | Must be blocked (`dns-sinkhole`). |
| `dns.control_domain` (default `example.com`) | Must resolve, to prove DNS works at all. |
| `mask.icloud.com`, `mask-h2.icloud.com` | Must be blocked, so Apple devices use the router's DNS instead of iCloud Private Relay. |
| 20 popular domains and their `www.` names (`google.com`, `apple.com`, `wikipedia.org` and others; the list is in `internal/checks/dnsload.go`) | A burst of 40 queries at once, to catch a resolver that silently drops queries (`dns-reliability`). Only on the router's LAN. |
| 12 random names under `example.com` | Uncached lookups that must travel upstream, to catch upstream failures. Only on the router's LAN. |
| `<nas-ip>.0123456789abcdef0123456789abcdef.plex.direct` | Checks that Plex's direct-connection names are not blocked (`plex-direct`). Only with `nas.host` set. The name embeds your NAS's tailnet address (a 100.64.0.0/10 address, not reachable from the internet) and a fixed dummy hash, never your server's real one. |

**On the router only,** one extra `whoami.akamai.net` query goes straight to the DNS server the
upstream network (the hotel or cafe) handed out, outside the tunnel. Comparing the two answers is
how transmog tells "the local network is answering your DNS" apart from "an unfamiliar resolver".
With the lookups described above, this is all transmog sends to the upstream network's own
equipment; it never scans it.

## Your router and your tailnet, on every run

- **The router itself:** DNS queries to its LAN address, and on a laptop one single-byte UDP packet
  to the router's discard port (9) when the laptop has not yet learned the router's MAC address.
- **Local state only:** Tailscale's status through its local socket, OpenWrt settings (`uci`),
  `/proc` and AdGuard Home's config file. With a WireGuard tunnel, also the state of the router's
  WireGuard interfaces, read from the kernel: peer addresses, allowed IPs, handshake times and
  byte counts. The kernel's answer includes the interface's private key and any preshared key;
  transmog skips those fields and never stores, shows or logs a key. Nothing leaves the device
  for these. On the router,
  `serve` also asks tailscaled for the HTTPS certificate of the router's MagicDNS name; tailscaled
  obtains it from Let's Encrypt, which publishes that name in the public certificate logs, as it
  does for every `tailscale cert`. Nothing happens unless HTTPS is enabled for your tailnet.
- **Your tailnet, only after proof.** First, one request to `http://<nas>:32400/identity` (Plex),
  or to your first `http` service on a tailnet address that has a `contains` text. Nothing else on the tailnet is probed
  until that answer matches the identity you pinned, which proves the path really reaches your home.
  Then: a ping to the NAS, connection attempts to the ports that must stay blocked (`nas.blocked_ports`,
  `exit_node.blocked_ports`, `acl.blocked`), on the router port 22 of up to 12 other online devices
  of your own tailnet (which must also be blocked), and your own `services`. Only your gear counts:
  a device shared into your tailnet, a device of someone you shared with, a Mullvad exit node, and
  any device whose MagicDNS name is not in your tailnet's domain are never probed. A router signed
  in as a user probes that user's devices and the tailnet's tagged devices, not another member's
  laptop. When tailscaled does not say who owns a device, it is left alone.
- **With no tunnel configured,** none of the tailnet probes run.

Targets must be tailnet addresses, inside `tailnet_routes`, or the router. transmog refuses a config
that points a probe anywhere else.

## Only when you ask

| What | Destination | When |
|---|---|---|
| Speed test | `https://speed.cloudflare.com` (`speed.url`): downloads and uploads for about 15 seconds, roughly 50 to 150 MB, plus TCP handshakes to measure latency | Only from the speed button on the page or `transmog run --speed`. At most once every 2 minutes. Never on a schedule. |
| `transmog setup` | The three IPv4 echo services above (only while an exit node is in use, to measure your home IP), and one `/identity` request to port 32400 of each online tailnet device, to find your Plex server | When you run setup (`install.sh --setup` runs it after installing). |
| `transmog failtest` | Nothing external. It stops Tailscale for up to 2 minutes and watches the router's connection table. | Only when you run it. |

The page footer links to the project's GitHub page. Your browser only goes there if you click it.

## Changing who is contacted

| What | Setting |
|---|---|
| IP echo services | `egress.observers_v4` and `egress.observers_v6`: a list of `{"url": "https://...", "operator": "name", "format": "text"}` (`text`: the body is the address; `trace`: Cloudflare's `ip=` format). URLs must be HTTPS. List at least two different operators, or the egress checks can never reach a quorum; three lets one be down without leaving the answer undetermined. |
| Speed test server | `speed.url`, HTTPS, a server that speaks Cloudflare's `__down` and `__up` endpoints. |
| Ad and control domains | `dns.ad_domains`, `dns.control_domain`. |
| Tailnet probes | `nas`, `exit_node`, `acl.blocked`, `services`. Leave them empty and nothing on your tailnet is probed. |

The captive portal probes, the STUN servers and the DNS burst list are built in. To change them,
edit the source and build your own binary.

```json
"egress": {
  "observers_v4": [
    { "url": "https://www.cloudflare.com/cdn-cgi/trace", "operator": "cloudflare", "format": "trace" },
    { "url": "https://api.ipify.org", "operator": "ipify", "format": "text" },
    { "url": "https://ifconfig.me/ip", "operator": "ifconfig.me", "format": "text" }
  ]
}
```

## What is stored on the device

On the router:

| Where | What | Size | Kept |
|---|---|---|---|
| `/etc/transmog/config.json` (flash) | Your settings: home IP, tailnet addresses, Plex machine ID, services. Mode 600, in a directory only root can read. | A few KB | Until you delete it. Uninstalling keeps it. |
| `/etc/transmog/config.json.bak` (flash) | The previous config, written on each save so you can restore it. | A few KB | Until the next save. |
| `/etc/transmog/journal.log` (flash) | Recent changes: verdict changes, the tunnel going down and up, uplink changes (including the Wi-Fi network names the router joined), the side switch, admin sign-ins with the browser's LAN address, and connections that left outside the tunnel (one line a minute at most). | The last 200 entries; the file is cut back to them each time it reaches 400 lines | Across reboots, until trimmed or deleted. |
| `/etc/transmog/switch.last` (flash, GL.iNet) | The tailnet address of the exit node the side switch last turned off, so turning it back on can restore it. Mode 600. | One address | Until a later flip replaces it; uninstalling removes it. |
| `/tmp/transmog/run-*.json` (RAM) | Full reports of recent runs: every check's result, your public IP, tailnet addresses, the uplink's network name, gateway and signal. | The last 96 runs (`--keep`) | Until reboot. |
| `/tmp/transmog/speed.json` (RAM) | Speed test results and which network each was measured on. | The last 48 tests | Until reboot. |
| System log (`logread`) | Start-up and warning lines. | OpenWrt's log buffer | Until reboot. |

On a laptop behind the router, `transmog run` writes each report as JSON to `runs/` in the current
directory (or `--out`), and keeps nothing else.

On a computer of its own, `transmog run` writes no report unless `--out` is given. The only file
is the settings file, `~/.config/transmog/config.json` (mode 600, in a folder only you can read),
which holds what you approved: the exit addresses and the resolver ranges. `transmog setup` keeps
the settings as they were beside it as `config.json.bak`. Nothing else is stored, and nothing is
logged.

To wipe everything: `sh install.sh --uninstall`, then `rm -rf /etc/transmog` on the router, and
reboot to clear `/tmp`.

## What the page shows

The status page is served only on the router's LAN address and its tailnet address, never on the
network it joins. Anyone on the router's Wi-Fi (or on your tailnet, if the policy allows) can open
it without signing in and see:

- the verdict, every check's result and details, and the run history;
- your public IP and home IP, tailnet addresses (NAS, exit node, services) and the uplink's Wi-Fi
  name, as the checks report them;
- the Recent changes journal;
- the config (Settings opens read-only; saving needs the router admin password, and the password
  never crosses the network).

The page loads nothing from other sites: a strict content policy allows only the router's own files.

## Lending the router: `page.mask_ips`

Set `"page": {"mask_ips": true}` when other people use the router's Wi-Fi. Then:

- public IPv4 addresses show as their first two parts (`203.0.x.x`), and public IPv6 addresses as
  their first two groups followed by `:x`;
- the uplink's Wi-Fi name shows only its first letter (`H…`), on the page and in the journal;
- the config view is masked the same way unless the admin is signed in.

LAN and tailnet addresses stay visible, since they are what you need to diagnose a problem and are
not reachable from the internet.

Masking applies when a run or journal entry is recorded, and again whenever the page shows a run,
so runs stored before you turned it on are masked on the page too. Journal entries recorded before
then show public addresses masked, but a Wi-Fi network name in them stays as it was recorded. The
files on the router keep what they recorded: reboot to clear run history, and delete
`/etc/transmog/journal.log` to clear the journal. The command line (`transmog run` over SSH) always
shows full values.

Masking at record time is one-way. With `mask_ips` on, the public addresses a run observed are not
stored anywhere on the router, so signing in as the admin shows the real values only for the
running config, never for a past run or journal line. Turn masking off before a trip if you want
the full history afterwards.
