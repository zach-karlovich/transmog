# Configuration

Setup writes `/etc/transmog/config.json` on the router. Change it in any of three ways:

| Way | When |
|---|---|
| **Settings** on the status page | Most changes. Sign in with the router admin password. |
| `transmog setup` over SSH | Rediscover the exit node, home IP and NAS. |
| Edit the file, then `/etc/init.d/transmog restart` | Anything, by hand. |

## The Settings page

Open **settings** in the page header. Anyone on the router's Wi-Fi can view it (masked like the page);
saving needs the router admin password.

- The password never crosses the network: the page answers a one-time challenge with a hash of it.
- Five wrong attempts lock sign-in for five minutes. Sign-ins and saves appear in Recent changes.
- **Test services** runs your service probes before you save.
- A save is checked exactly as at startup, so an invalid config is never written. The previous file is
  kept, and **Restore the previous version** brings it back.
- Changes apply without a restart, except the LAN address.

## Options

Every option has a working default except the ones setup fills in.

| Option | What it does |
|---|---|
| `expected_egress` | `home` or `direct`. On the router, the exit node setting and switch decide; this is the fallback. |
| `home_ip`, `home_ipv6_prefix` | Where traffic must exit under the home profile. |
| `router_lan_ip`, `router_mac` | The router, as a laptop sees it. |
| `nas.host`, `nas.plex_machine_id` | Plex server's tailnet IP and identity. The identity proves the path reaches home. |
| `nas.blocked_ports`, `exit_node.blocked_ports`, `acl.blocked` | Ports the tailnet policy must drop. |
| `services` | Your own gear to check. See below. |
| `tailnet_routes` | Subnets a tailnet node advertises, as the admin console shows them. |
| `dns.*` | Ad domains that must be blocked, and which resolvers count as yours. |
| `egress.observers_v4`, `egress.observers_v6` | The IP echo services. At least two operators must agree. |
| `speed.min_1080p_mbps`, `speed.min_4k_mbps` | The marks on the speed bars. |
| `kill_switch` | Block instead of report when the tunnel drops. See below. |
| `page.mask_ips` | Show public addresses as `203.0.x.x` and hide the Wi-Fi name. |

`config.local.json.example` shows a complete file.

## Your own services

Check your own gear on every run: a Pi, Home Assistant, another NAS. Add them under **Your services**
in Settings, or in `services`:

```json
"services": [
  { "name": "hass", "host": "100.64.0.30", "probe": "http", "port": 8123,
    "path": "/manifest.json", "contains": "Home Assistant" },
  { "name": "hass-ssh", "host": "100.64.0.30", "probe": "blocked", "port": 22 }
]
```

| Probe | Fields | A pass means |
|---|---|---|
| `ping` | host | It answers a ping |
| `tcp` | host, port | The port accepts a connection |
| `http` | host, port, path, status, contains, https | The page answers with that status (default 200), and the text if set |
| `blocked` | host, port | The tailnet policy drops the port. Needs a `tcp` or `http` service on the same host. |

**Rules** (enforced when saving):

- Hosts are IP addresses on the tailnet, the router, or inside a subnet route the Plex server shares.
  No hostnames.
- Probes wait until the path is proven to reach home: by Plex's identity, or without Plex, by the first
  `http` service with a `contains` text.
- A port you list as open is not also required to be blocked.

**Allow it in your tailnet policy**, for example:

```json
{ "src": ["tag:beryl"], "dst": ["hassbox"], "ip": ["tcp:8123"] }
```

**If a check says "router only"**, the service answers the router but not devices on its Wi-Fi. The
host does not route replies back to the router's LAN. Fix it once on the router by adding this to
`/etc/firewall.user`:

```sh
iptables -t nat -C postrouting_rule -s 192.168.8.0/24 -d 100.64.0.0/10 -o tailscale0 -j MASQUERADE 2>/dev/null ||
  iptables -t nat -A postrouting_rule -s 192.168.8.0/24 -d 100.64.0.0/10 -o tailscale0 -j MASQUERADE
```

It only affects traffic to tailnet addresses. Your tailnet policy still decides what is reachable,
and internet traffic through the exit node is untouched.

## Kill switch

GL firmware fails open: while Tailscale restarts (on every uplink reconnect), LAN traffic briefly uses
the local network. HTTPS stays encrypted, but that network sees which sites you visit.

| Setting | While the tunnel is down |
|---|---|
| `"kill_switch": false` (default) | Internet keeps working. `fail-closed` and `lan-leak` report it loudly. |
| `"kill_switch": true` | No internet at all, which looks like broken Wi-Fi, until the tunnel is back. |

`transmog failtest` proves either behavior with live traffic.

## Lending the router

Set `"page": {"mask_ips": true}`. Anyone on its Wi-Fi can open the page; this hides your home IP and
the networks it has joined.
