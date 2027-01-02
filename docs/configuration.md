# Configuration

transmog needs no configuration. With none, it checks the router's own security, reports where
traffic leaves, and every check that needs a value you have not set skips and names it. This page
covers what you can set, and why you might.

The config is a JSON file:

| Where | File |
|---|---|
| On the router | `/etc/transmog/config.json` (mode 600). The installer never overwrites it unless you pass `CONFIG=file`, and then it keeps a `.bak`. |
| On a laptop | `--config <file>`, or the first of these that exists: `config.local.json` in the current directory, then your own `~/.config/transmog/config.json`, then `/etc/transmog/config.json`. |

On macOS and Linux your own file moves with `XDG_CONFIG_HOME` when that holds an absolute path. On
Windows it is `%AppData%\transmog\config.json`. The router never reads one: there, `transmog run`
over SSH uses `config.local.json` in the current directory when there is one, else the installed
file.

Change it in any of three ways:

| Way | When |
|---|---|
| **Settings** on the status page | Most changes. Sign in with the router admin password. |
| `transmog setup` over SSH on the router | Discover the exit node, home IP, Plex server, LAN address and MAC, and confirm each one. `--yes` accepts them all. |
| Edit the file, then `/etc/init.d/transmog restart` | Anything, by hand. |

`config.local.json.example` in the repository shows a complete file.

## The Settings page

Open **settings** in the page header. It shows the running config as a form.

- **Anyone who can open the page can read it**, masked like the status page when `page.mask_ips` is
  on. Saving, restoring and **Test services** need the router admin password (root's password; on
  GL.iNet, the admin page password).
- **The password never crosses the network.** The page fetches a one-time challenge and answers it
  with an HMAC keyed with the password's hash. The router's stored hash never leaves it. On the LAN
  the page is plain HTTP; over the tailnet it is HTTPS when the tailnet issues certificates (see
  [reference.md](reference.md#the-status-page)), and a session signed in there is never accepted
  over plain HTTP.
- **Sessions** live in memory only, end after 15 idle minutes (12 hours at most), and work only from
  the address that signed in. Five wrong passwords from one address lock it out for five minutes.
  After any wrong password, sign-ins on the same path (the LAN, or the tailnet) wait 1 second,
  doubling with each further failure in the last 5 minutes up to 30 seconds, so guessing from many
  addresses stays slow; failures on the LAN never hold sign-in over the tailnet.
- **A save is validated exactly as at startup,** so the page can never write a config the service
  would refuse. The previous file is kept as `config.json.bak`, and **Restore the previous version**
  brings it back. Changes apply at once, without a restart, except `router_lan_ip`.
- **Suggestions:** when a run detects a value, such as a Plex machine ID or a changed home IP,
  Settings offers it.
- **Plain HTTP has limits.** The page is plain HTTP, so someone watching a shared LAN could capture
  a sign-in and guess passwords against it offline. If the router stores its password as md5-crypt
  (`$1$`), which is quick to guess, the page says so. Sign in over the tailnet, or only on a LAN you
  trust. Details are in [SECURITY.md](../SECURITY.md).

Off the router (a laptop, or plain Linux), Settings is view-only: edit the file and restart.

## Traffic mode

`expected_egress` says where traffic should leave. It decides what the egress checks expect and
what the headline may claim.

| Value | Meaning |
|---|---|
| `""` (empty, the default), or `auto` | Decided on every run; see below. |
| `home` | Traffic should exit at home through a Tailscale exit node, or through the router's WireGuard client. The public address must equal `home_ip`. |
| `direct` | A tunnel exists, but it is off (the exit node, or the WireGuard client). Traffic leaving directly is expected, and the headline says "Not protected: direct mode". |
| `none` | No tunnel is expected. Tunnel checks skip; everything else still runs. Always honored, wherever transmog runs. |

**How auto resolves**, in order:

1. The `--expect` flag, when given (`home`, `direct` or `none`; `auto` means as if no flag).
2. `expected_egress: "none"`, when set.
3. **On a GL.iNet router:** GL's exit node setting, which is your intent (the admin page or the side
   switch). An exit node is set: `home`. Tailscale is on but no exit node is set: `direct`. Tailscale
   is off: `none` when the config describes no tunnel, otherwise `direct` (`expected_egress` says
   `home` or `direct`, or the config names a `home_ip`, `exit_node.host` or `nas.host`): a tunnel that
   is set up but turned off is unprotected, not absent. GL's setting wins over
   `home` and `direct` in the config, and over what Tailscale is doing right now: if Tailscale quietly
   lost the exit node, the run expects home and the egress check fails, as it should.
   With no exit node set, GL's VPN client settings come next: a WireGuard client that is turned on is
   `home`, through that tunnel. One that is set up but turned off, while Tailscale is off too, is
   `direct` (set `expected_egress` to `none` if an unused client is only left over).
4. **On another router:** Tailscale's own state. Running with an exit node: `home`. Running without
   one: `direct`. Not running (stopped, logged out, not installed or unreadable): `expected_egress` if
   set, otherwise `direct` when the config describes a tunnel (as above), otherwise `none`.
   With no exit node in use, a WireGuard interface in `/etc/config/network` whose peer routes all
   IPv4 (`route_allowed_ips` with `0.0.0.0/0`) counts as it does on GL: enabled is `home`, disabled
   is `direct`. A WireGuard full tunnel set up by hand is found by the traffic it carries.
5. **On a laptop:** `expected_egress` if set. Otherwise the laptop's own Tailscale, if it runs (and
   `client-tunnel` warns, since results then describe the laptop). Otherwise `none` when the config
   names no `home_ip`, `exit_node.host` or `nas.host`, and unset when it does: a laptop cannot read
   the router's exit node setting, so the headline reads "Not verified" until you set
   `expected_egress` or pass `--expect`.

**A VPN transmog does not check changes none of this.** transmog verifies a Tailscale exit node or
a WireGuard full tunnel. When the router sends LAN traffic into anything else (GL.iNet's OpenVPN
client, more than one GL.iNet VPN client turned on at once, a WireGuard client on GL.iNet firmware
older than 4.8, a WireGuard tunnel for a few subnets only, or any other `tun` or `ovpn`
interface), the mode still resolves to `none` or
`direct`, but the headline reads "Not verified: another VPN is in use" instead of saying that
traffic exits directly, and the Mode on the page reads "other VPN". The egress checks then describe
the router's own connection, and say so. GL.iNet's OpenVPN client is read from its settings, so it
is named while it is down too. Any other VPN is read from the live routing tables, so while it is
down the page reads as it would without one.

The report records the resolved mode and where it came from (for example
`router: exit node 100.64.0.20, switch on`, `router: WireGuard client on (wgclient1)`, or
`router: tailscale disabled, tunnel configured`).
Between runs the router follows the same rule for the page and for `leak-watch`'s pauses.

## Options

Every option is optional. Lists left out get their defaults; an empty list (`[]`) means none.
Unknown keys are an error, so a typo never silently falls back to a default.

### General

| Option | Type | Default | Meaning |
|---|---|---|---|
| `expected_egress` | string | `""` (auto) | `home`, `direct`, `none`, or empty/`auto`. See [Traffic mode](#traffic-mode). |
| `home_ip` | IPv4 | none | Your home's public IPv4 address, as an IP literal. Under `home`, traffic must exit here. A documentation address (198.51.100.x, 203.0.113.x, as in these docs) loads, with a note that it looks like an example. |
| `home_ipv6_prefix` | IPv6 prefix | none | Under `home`, public IPv6 outside this prefix fails (a tunnel bypass). Example `2001:db8:1::/48`. |
| `exit_ips` | list of addresses or ranges | `[]` | On a computer of its own: where your traffic may come out, IPv4 or IPv6, as numbers and never as names, such as `["203.0.113.7", "2001:db8:1::/48"]`. Each must be public, and no wider than /16 (IPv4) or /32 (IPv6). `transmog setup` writes it. `home_ip` and `home_ipv6_prefix` count as approved exits too, so one file works on the router and on a computer. The router's own checks do not use it. |
| `router_lan_ip` | private IPv4 | detected on the router, 192.168.8.1 on a laptop | The router's LAN address. See [The router's address](#the-routers-address). Takes effect after a restart. |
| `router_mac` | MAC | none | The router's LAN MAC, such as `aa:bb:cc:dd:ee:ff`. Lets a laptop prove its gateway is this router. |
| `tailnet_routes` | list of CIDR | `[]` | Private subnets a tailnet node at home advertises, exactly as the Tailscale admin console shows them (for example `192.168.50.0/24`). Only needed when the home server is reached by a subnet route. Must not overlap the router's LAN. |
| `kill_switch` | bool | `false` | GL.iNet routers only. Drop LAN traffic while the tunnel is down. See [Kill switch](#kill-switch). |
| `page.mask_ips` | bool | `false` | Mask public addresses and the Wi-Fi name on the page. See [Lending the router](#lending-the-router). |
| `services` | list | `[]` | Your own gear to check. See [Your own services](#your-own-services). |

### Home server (`nas`)

A Plex server at home. Its identity proves the path really reaches your home before anything else on
the tailnet is probed.

| Option | Type | Default | Meaning |
|---|---|---|---|
| `nas.host` | IP | none | The server's tailnet address (100.64.0.0/10), or an address inside `tailnet_routes`. |
| `nas.plex_port` | int | `32400` | Plex's port. Also the positive control for `acl-blocked` (without a NAS, the first `http` service on a tailnet address with `contains` is). |
| `nas.plex_machine_id` | string | none | Plex's `machineIdentifier`, from `http://<server>:32400/identity`. Optional: without it, `plex-identity` reads the ID and Settings offers it, and every probe that needs proof of home skips until it is set. |
| `nas.blocked_ports` | list of int | `[22, 445, 5000, 5001]` | Ports that listen on the server (SSH, SMB, NAS admin) that your Tailscale access rules must drop. A real listener that times out is strong proof the rules filter. |

### Exit node and access rules

| Option | Type | Default | Meaning |
|---|---|---|---|
| `exit_node.host` | tailnet IP | none | The exit node's tailnet address. Must be in 100.64.0.0/10 or Tailscale's IPv6 range. On GL.iNet, the side switch turns this one on. Without it, "on" keeps an exit node chosen in the GL admin panel since, and otherwise turns on the one it last turned off (saved in `/etc/transmog/switch.last`). When the router is set to an exit node this does not name, Settings offers it. |
| `exit_node.blocked_ports` | list of int | `[22]` | Ports on the exit node the access rules must drop. |
| `acl.blocked` | list of `ip:port` | `[]` | Extra targets the router must not reach, such as `100.64.0.40:22` (IPv6 as `[addr]:port`). Tailnet addresses, the router, or addresses inside a `tailnet_routes` subnet that `nas.host` shares. |

On the router, SSH on up to 12 other online devices of your own tailnet is added automatically, so a
device joined later is covered without a config change. Only your own devices count: devices
shared into your tailnet or belonging to someone you shared with, Mullvad exit nodes, names outside
your tailnet's MagicDNS domain, devices whose owner tailscaled does not report and, when the router
is signed in as a user, other members' untagged devices are left alone.

### DNS (`dns`)

| Option | Type | Default | Meaning |
|---|---|---|---|
| `dns.ad_domains` | list | `doubleclick.net`, `pagead2.googlesyndication.com` | Names the router's DNS must block (`dns-sinkhole`). Empty skips the check. |
| `dns.control_domain` | string | `example.com` | A name that must resolve, proving DNS works at all. |
| `dns.resolver_cidrs` | list of CIDR | Quad9's `74.63.16.0/20` and Cloudflare's published IPv4 ranges | Resolver addresses that count as yours (`dns-resolver`). |
| `dns.resolver_ptr_suffixes` | list | `quad9.net`, `pch.net` | Reverse DNS names that count as yours. |
| `dns.expect_filtered` | bool | `false` | On a computer of its own: also check that your DNS blocks ads and iCloud Private Relay (`dns-sinkhole`, `private-relay`). The router always checks both. |

On a computer of its own, only the ranges you list in `dns.resolver_cidrs` count as approved: the
defaults above are the router's upstreams and are not used there. `transmog setup` writes the range
of the resolver it sees.

If you use another upstream resolver, `dns-resolver` prints the address it saw; add its range here.
On the router, a resolver that belongs to one of AdGuard Home's upstreams passes without this.

### Public IP services (`egress`)

| Option | Type | Default | Meaning |
|---|---|---|---|
| `egress.observers_v4` | list | Cloudflare trace, ipify, ifconfig.me | Services that report your public IPv4 address. |
| `egress.observers_v6` | list | Cloudflare trace, api6.ipify.org, ifconfig.me | The same for IPv6. |

Each observer is `{"url": "https://...", "operator": "name", "format": "text"}`. The URL must be
HTTPS. `format` is `text` (the body is the address) or `trace` (Cloudflare's `ip=` lines). The
quorum counts distinct operators, so list at least two; three lets one be down. See
[privacy.md](privacy.md#changing-who-is-contacted) for an example.

### Speed (`speed`)

| Option | Type | Default | Meaning |
|---|---|---|---|
| `speed.url` | HTTPS URL | `https://speed.cloudflare.com` | The test server. It must speak Cloudflare's `__down` and `__up` endpoints. |
| `speed.min_1080p_mbps` | number | `12` | The 1080p mark on the speed bars. |
| `speed.min_4k_mbps` | number | `50` | The 4K mark. A pass needs this much download. Must be at least the 1080p mark. |

## When the config has a problem

`transmog serve` never stops over its config. If the file does not load, it logs why, runs with the
defaults, and the page shows the errors in a banner that points to Settings. A save from Settings
always loads, so saving a fixed config clears it.

`transmog run` does the same with its default file on the router, and with `--scope client`. With
`--config <file>` named explicitly, a file that does not load is an error (exit code 2). On a
computer of its own every settings file that does not load is an error, and so is a named file
that does not exist: the settings say what was approved, and a result judged without them would
mislead. A config readable by other users gets a warning: `chmod 600` it.

## The router's address

When `router_lan_ip` is empty, transmog finds it:

- **On the router:** the LAN bridge's address (`br-lan`), or OpenWrt's LAN setting. If neither is
  found, it falls back to 192.168.8.1, the GL.iNet factory default.
- **On a laptop:** 192.168.8.1, the GL.iNet factory address. A laptop never takes its default
  gateway as the router: that would make any network look like the travel router, and the same
  config would validate differently on each network. On a GL.iNet router at the factory address
  this works with no config. Behind any other router (or a GL.iNet router on another address), set
  `router_lan_ip`, or every run reports "Not on the travel router". Set `router_mac` too to verify the
  router from a laptop.

## Your own services

Check your own gear at home on every run: a Pi, Home Assistant, another server. Add them under
**Your services** in Settings, or in `services`:

```json
"services": [
  { "name": "hass", "host": "100.64.0.30", "probe": "http", "port": 8123,
    "path": "/manifest.json", "contains": "Home Assistant" },
  { "name": "hass-ssh", "host": "100.64.0.30", "probe": "blocked", "port": 22 }
]
```

Each service becomes a check named `svc-<name>`.

| Probe | Fields | A pass means |
|---|---|---|
| `ping` | `host` | It answers a ping (ICMP, or a TCP connect to another service on the same host). |
| `tcp` | `host`, `port` | The port accepts a connection. |
| `http` | `host`, `port`, `path` (default `/`), `status` (default 200), `contains`, `https` | A GET answers with that status, and with `contains` (up to 64 characters) somewhere in the first 4 KB. With `https: true` the certificate is verified as usual, so it must be valid for that IP address. |
| `blocked` | `host`, `port` | The port times out: your Tailscale access rules drop it. |

**Rules,** enforced when the config loads or is saved:

- `name` is 1 to 24 lowercase letters, digits or dashes, unique. At most 16 services.
- `host` is an IP address: a tailnet address, the router, or inside a `tailnet_routes` subnet that
  `nas.host` shares. Never a hostname, since a DNS answer on a foreign network could be spoofed.
- A `blocked` probe needs a `tcp` or `http` service on the same host, as its positive control: a
  timeout alone cannot tell "blocked" from "switched off". A port cannot be both open and blocked.
- **The path must be proven first.** With `nas.host` set, Plex's identity proves it. Without it, one
  `http` service on a tailnet address needs a `contains` text that only your server returns; the
  first such service is the proof, and the others wait for it. A service on the router cannot be
  the proof, since the router answers even when the tunnel is down: such a config loads, with a
  note saying so, and the tailnet probes skip until something at home can prove the path.
- A port you list as open is dropped from the default must-be-blocked list (for example SSH on a
  device you do want to reach).

**Test services** in Settings runs the probes once before you save.

## Sending traffic home

The protection checks need a tunnel home. transmog is built around Tailscale:

1. **An exit node at home.** Run Tailscale on an always-on machine at home, advertise it as an exit
   node, and approve it in the admin console.
2. **The router on your tailnet.** On GL.iNet firmware: in the admin page, Applications, Tailscale,
   sign in, turn on **Custom Exit Node** and choose the home machine. The side switch, if the model
   has one, then turns the exit node on (away from the dot) and off (toward the dot). On another
   OpenWrt router, install Tailscale and run `tailscale up --exit-node=<home node>`; transmog reads
   tailscaled's state.
3. **Your home IP.** Set `home_ip`, or run `transmog setup` on the router while the exit node is on:
   it measures the address and asks you to confirm it. If your ISP changes it later and traffic still
   exits through the exit node, `egress-ipv4` warns and Settings offers the new address.
4. **Optional:** `nas.host` and `nas.plex_machine_id`, or `services`, to check what is reachable at
   home and what is not.

**Tag the router and limit it.** Give the router's Tailscale node a tag, and allow that tag only the
exit node and the services you check. A Tailscale policy with grants, for example:

```json
"grants": [
  { "src": ["tag:travel-router"], "dst": ["autogroup:internet"], "ip": ["*"] },
  { "src": ["tag:travel-router"], "dst": ["100.64.0.10"], "ip": ["tcp:32400"] },
  { "src": ["tag:travel-router"], "dst": ["100.64.0.30"], "ip": ["tcp:8123"] }
]
```

`acl-blocked` and the `blocked` probes then prove the rest really is blocked. A tagged node's key also
does not expire, which keeps `tailscale-key` quiet.

### WireGuard instead of Tailscale

A plain WireGuard tunnel home works too. transmog sets nothing up for it and changes nothing on the
router: it reads the tunnel the router already has.

1. **A WireGuard server at home** that forwards the router's traffic to the internet, reachable on
   a UDP port from outside.
2. **A WireGuard client on the router** whose peer allows `0.0.0.0/0` (all IPv4), with persistent
   keepalive on (25 seconds is the usual value). On GL.iNet firmware 4.8 or newer: VPN, WireGuard
   Client, in the admin page. On stock OpenWrt: a `wireguard` interface with `route_allowed_ips`.
3. **Your home IP** in `home_ip`. If your ISP changes it later and traffic still exits at the
   address the tunnel itself connects to, `egress-ipv4` warns and Settings offers the new address.

The far end does not have to be your house. With a VPN provider, `home_ip` is the address that
provider's server exits at, which changes when you pick another server.

Nothing goes in the transmog config for the tunnel itself: the traffic mode follows the client's
on/off setting, as it follows the exit node setting for Tailscale (see
[Traffic mode](#traffic-mode)). What each check does with a WireGuard tunnel, and what is not
covered yet, is in [checks.md](checks.md#with-a-wireguard-tunnel).

On GL.iNet, turn on **Block Non-VPN Traffic** for the tunnel if you want your devices held while it
is down; `fail-closed` reads that setting. transmog's own [kill switch](#kill-switch) is for
Tailscale and is not used with WireGuard.

### Router-only services

A check that says **router only** means the service answers the router but not devices on its
Wi-Fi: the host at home does not route replies back to the router's LAN (a host without
`--accept-routes`, for example). Fix it once on the router by masquerading LAN traffic to the
tailnet. On GL.iNet firmware 4.x, add this to `/etc/firewall.user` (adjust the subnet if your LAN is
not GL's default 192.168.8.0/24):

```sh
iptables -t nat -C postrouting_rule -s 192.168.8.0/24 -d 100.64.0.0/10 -o tailscale0 -j MASQUERADE 2>/dev/null ||
  iptables -t nat -A postrouting_rule -s 192.168.8.0/24 -d 100.64.0.0/10 -o tailscale0 -j MASQUERADE
```

It only affects traffic to tailnet addresses. Your access rules still decide what is reachable, and
internet traffic through the exit node is untouched. The installer does not add it.

## Kill switch

GL.iNet firmware fails open: whenever Tailscale restarts (GL restarts it on every uplink reconnect),
LAN traffic briefly leaves through the upstream network. HTTPS stays encrypted, but that network can
see which sites you visit.

| Setting | While the tunnel is down |
|---|---|
| `"kill_switch": false` (default) | Internet keeps working. `fail-closed`, `lan-leak` and `leak-watch` report it loudly. |
| `"kill_switch": true` | Devices on the LAN get no IPv4 internet until the tunnel is back, which looks like broken Wi-Fi. |

The kill switch is one IPv4 routing rule per LAN bridge. It does not hold IPv6: on a router that
routes IPv6, `fail-closed` warns "IPv4 only" and the page shows the same note next to the kill
switch. It also does not hold the router's own traffic, which includes the DNS lookups the router
makes for devices.

It is off by default on purpose: a kill switch that silently cuts the internet during a tunnel
outage is worse than a loud report. When on, it follows GL's exit node setting: it applies only
while an exit node is set, so turning the exit node off (side switch toward the dot) restores the
internet. It needs GL.iNet firmware, since it reads GL's exit node setting; elsewhere it is not
applied and the service log says why.

The rules live in the kernel and are kept in step by the service, which sets two limits:

- **After a reboot** they do not exist until `transmog serve` has started, a few seconds after
  the network. Traffic that leaves in that window is reported as "carried over", not held.
- **If the service is stopped** they stay as they were. Turning the exit node off in the GL admin
  page then leaves the LAN blocked: move the side switch (it applies the change itself), run
  `transmog killswitch` on the router, or start the service again. A crashed service is
  restarted after a minute, for as long as it takes.

`transmog failtest` stops Tailscale briefly while you browse and shows which behavior you get.

The kill switch belongs to the Tailscale setup. With a WireGuard tunnel it is never applied, and
`fail-closed` says so if `kill_switch` is on: GL.iNet's own **Block Non-VPN Traffic** does that job
for its VPN client, and `fail-closed` reports which way it is set.

## Lending the router

Set `"page": {"mask_ips": true}` when other people use the router's Wi-Fi. Anyone on it can open the
page; masking hides your home IP and the networks the router has joined:

- public IPv4 addresses show as `203.0.x.x`, public IPv6 addresses as their first two groups;
- the uplink's Wi-Fi name shows only its first letter;
- Settings is masked the same way unless the admin is signed in.

Runs stored before you turned it on are masked on the page too. Journal entries from before then
keep any Wi-Fi name they recorded. The command line always shows full values.
[privacy.md](privacy.md#lending-the-router-pagemask_ips) has the details.
