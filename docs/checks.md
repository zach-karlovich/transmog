# Checks

Every check transmog runs, grouped as the status page groups them. Each row on the page shows the
plain name; the ID is in its detail and in the terminal output.

**Where it runs.** *Router* checks run only in `transmog serve` or `transmog run` on the router.
*Laptop* checks run only on a device on the router's LAN. *Both* run in either place. A check that
does not apply where transmog runs is left out of the summary.

**Impact.** A *protection* problem means the network may not be private or secure, and it decides
the headline. A *health* problem (a server asleep, slow DNS) is listed in its own block and never
changes the headline. A few checks can find both kinds; the table says which.

**Results.** Pass, warn, fail or skip. A skip always says why. Behind a captive portal, or with no
internet on the uplink, every check that needs the internet skips at once instead of timing out.
The one exception is `dns-resolver` with no internet: the two connectivity probes are names, so a
resolver that answers nothing looks like an uplink that carries nothing, and this row shows which.

**Rechecks.** A network probe that fails is tried again 10 seconds later. If the second try passes,
the result is a warning marked "recovered", so a passing hiccup stays visible in the history
without being called a failure.

## Internet connection

| Name | ID | Runs on | Impact | A pass needs | Skips when |
|---|---|---|---|---|---|
| Wi-Fi login page | `captive-portal` | Router | Protection | Apple's and Google's connectivity checks both answer untouched over the upstream network | Never |
| Clock | `clock` | Both | Health | The clock agrees within a minute with the `Date` header of two IP echo services, fetched over verified HTTPS | No internet |

A wrong clock breaks encrypted DNS and Tailscale, which looks like a network problem. That is why
it is checked at all.

## This device

These run only on a laptop (or any client on the LAN), and describe that device.

| Name | ID | Runs on | Impact | A pass needs | Skips when |
|---|---|---|---|---|---|
| Connected to the router | `on-router` | Laptop | Protection | The default gateway has `router_lan_ip` and the MAC in `router_mac` | Never. A gateway at another address warns (not on the travel router). Without `router_mac` it warns: every GL.iNet router uses 192.168.8.1 |
| VPN on this device | `client-tunnel` | Laptop | Protection | Public IPv4, public IPv6 and the home server are all routed outside any VPN or Tailscale on this device | Never. A tunnel on the laptop is a warning: results then describe the laptop, not the router |
| DNS goes to the router | `dns-path` | Laptop | Protection | Every nameserver in `/etc/resolv.conf` is the router | Never. DNS pointing elsewhere is a warning |

## Public IP and leaks

| Name | ID | Runs on | Impact | A pass needs | Skips when |
|---|---|---|---|---|---|
| Public IP | `egress-ipv4` | Both | Protection | Two independent operators report the same public IPv4 address, and it matches the traffic mode: `home_ip` for home; any address with no tunnel | No internet |
| Public IP for UDP | `egress-udp` | Both | Protection | The same, over UDP, from STUN servers (QUIC and video calls use UDP) | No internet |
| IPv6 | `egress-ipv6` | Both | Protection | No IPv6 route at all, or IPv6 exits inside `home_ipv6_prefix`, or IPv6 goes into the tunnel and is dropped there | No internet |
| If the tunnel drops | `fail-closed` | Router | Protection | LAN traffic is routed into the tunnel now. With the kill switch on, it would also be dropped if Tailscale's rules disappeared | No tunnel, direct mode, or no traffic mode |
| Leaks right now | `lan-leak` | Router | Protection | For a few seconds, no active LAN connection leaves through the upstream network, and the router's own tunnel traffic is seen (the positive control) | No tunnel, direct mode, no traffic mode, or no LAN device was active |
| Leaks between runs | `leak-watch` | Router | Protection | The same judgment applied to every new connection the kernel reports between runs (and to a read of the whole table every 10 seconds, which catches up after a missed event) saw no leak since the last run | No tunnel, `transmog run` (only `serve` watches), the service just started, or the router was in direct mode |
| WireGuard tunnel | `wireguard` | Router | Health | The peer all IPv4 is sent to completed a handshake in the last 3 minutes | Only listed when the tunnel is WireGuard |

Under direct mode, the egress checks warn by design, and the headline already says so. With no
tunnel, they pass and report the address, since there is nothing to compare it with.

The three egress checks measure the connection of the machine transmog runs on: the router's own,
or the laptop's through the router. On the router, whether your devices' traffic takes the same
path is what `fail-closed` models and `lan-leak` and `leak-watch` watch. A device sent around the
tunnel by a rule of its own (a VPN policy, a static route) shows up there, when it has traffic,
and not in the public IP.

`fail-closed` reads the router's routing rules and models what happens without Tailscale; nothing
is changed. `transmog failtest` proves the same thing with real traffic (see
[reference.md](reference.md#commands)). The model reads a rule's priority, table, input interface,
mark and addresses. A rule that also selects by something else (output interface, protocol,
ports, user) is applied as if it matched all traffic, and a pass that depended on such rules
becomes a warning ending in "unread rule". The rules Tailscale and GL firmware install have none.

`fail-closed`, `lan-leak` and `leak-watch` look at IPv4 only, and the kill switch is an IPv4 rule.
On a router that has an IPv6 route to the internet, each of the three warns where it would have
passed, and says so. `egress-ipv6` reports where IPv6 exits at the time of a run; nothing watches
IPv6 between runs or holds it when the tunnel drops.

`lan-leak` tells an active connection from an idle leftover by its packet counters. A connection
the kernel has offloaded (flow offloading) is counted as active, since its counters stand still
while it carries traffic. A vendor's own hardware acceleration may not mark connections that way.

`lan-leak` and `leak-watch` watch one uplink, the one that holds the default route. With two
uplinks in use at once (Wi-Fi and a tethered phone, say), a connection leaving by the other one
is not seen by either.

`lan-leak` and `leak-watch` judge the LAN devices' traffic. Connections the router opens itself,
from any of its own addresses including its LAN address, are left out. `leak-watch` hears new
connections through the kernel's connection tracking events, which need the `nf_conntrack_netlink`
module (OpenWrt package `kmod-nf-conntrack-netlink`). Without it the 10 second table read is the
whole feed, and the system log says so.

### With a WireGuard tunnel

When the router's own WireGuard client is the tunnel (see
[configuration.md](configuration.md#wireguard-instead-of-tailscale)), the same rows answer the same
questions, a little differently:

- **The egress checks are bound to the tunnel's interface.** GL.iNet keeps the router's own traffic
  out of its VPN client, so an ordinary probe from the router would measure the upstream network.
  A bound probe can only leave through the tunnel, and only hears answers that come back through
  it. A pass therefore reads "traffic sent into the WireGuard tunnel exits at home". With the
  tunnel dead the probes get no answer and the result is "undetermined", never the upstream
  network's address.
- **`wireguard` says whether the tunnel is alive.** It reads the interface's state from the kernel
  (what `wg show` prints; keys are never kept). WireGuard renews its keys every two minutes while
  traffic flows, so a handshake older than three minutes means nothing is getting through. That
  is a failure with persistent keepalive on, and a warning without it, because an idle tunnel
  then looks the same as a dead one. It is a health check: the protection checks around it decide
  the headline.
- **`fail-closed` reads the tunnel's routes.** A pass needs a LAN packet to be routed into the
  tunnel's own interface now; a route into any other interface, another VPN's included, fails. On
  GL.iNet it then reports what GL's **Block Non-VPN Traffic** setting says: on, and the blackhole
  route GL keeps behind the tunnel's is there, reads "fail-closed"; off reads "in tunnel", with a
  note that GL sends traffic out directly while the tunnel is down. GL's firewall decides which
  devices are sent into the tunnel (its VPN policies), and the firewall is not read: on GL the
  result is about the traffic GL marks for the tunnel, and says so. On stock OpenWrt the tunnel's
  routes live in the main table, and what holds your devices when the interface goes away is
  usually the firewall, which is not modeled: a route out of the upstream network behind the
  tunnel's is noted, not failed.
- **`lan-leak` and `leak-watch` work unchanged.** They look for LAN connections that left through
  the upstream network, whatever the tunnel is. They are what catches a device that GL's VPN
  policies send around the tunnel, and traffic that leaves while the tunnel is down.
- **`egress-ipv6`** asks through the tunnel first. No answer and no IPv6 route on the router is a
  pass, and so is no answer while the router's own IPv6 route goes into the tunnel (home has no
  IPv6 and drops it). No answer while the router has an IPv6 route somewhere else is a warning:
  whether your devices' IPv6 is dropped or leaves beside the tunnel is decided by the firewall,
  which is not read.
- **The Tailscale rows** (`tailscale-key`, `tailnet-routes`, `acl-blocked`) skip unless Tailscale
  also runs.

Not covered yet, and good to know:

- **Your home server and services are not probed through a WireGuard tunnel.** The "only your own
  gear" rule (below) recognizes a tailnet path, not this one, so those rows say the route does not
  go through a tailnet and skip. They work when Tailscale runs beside the tunnel.
- **One tunnel.** GL.iNet splits traffic between the VPN clients that are turned on, by its own
  policy, so with more than one on there is no single tunnel to verify and the headline reads
  "Not verified: another VPN is in use". The same goes for a router whose LAN traffic is routed
  into some other VPN while the WireGuard client is on. On stock OpenWrt, of several WireGuard
  interfaces the one the routing table sends LAN traffic into is checked.
- **GL.iNet firmware 4.8 or newer.** Older GL firmware lays out its VPN routing differently; there a
  WireGuard client shows as "another VPN".
- **On stock OpenWrt the router's own traffic rides the tunnel too,** so the connectivity probe
  cannot go around it. When nothing answers, the headline reads "No internet through the tunnel":
  the tunnel is down, or the upstream network is, or it wants a login.
- **DNS on GL.iNet.** GL can hand the tunnel its own DNS service. The DNS rows ask the router's
  resolver on its LAN address, as before, and do not follow a redirect GL's firewall applies to
  your devices' lookups.
- **`leak-watch` judges between runs on GL.iNet only,** as with Tailscale: elsewhere nothing tells
  it when the tunnel is switched on or off.

## DNS

These rows describe the router's own DNS service (dnsmasq, and AdGuard Home behind it) and the
resolver it forwards to. They do not read which resolver the router's DHCP hands to devices, and
they cannot see a device that brings its own (a resolver set by hand, or encrypted DNS in a
browser or an app): such a device bypasses everything in this section while the rows pass. On a
laptop, `dns-path` checks that one device.

| Name | ID | Runs on | Impact | A pass needs | Skips when |
|---|---|---|---|---|---|
| DNS resolver | `dns-resolver` | Both | Protection | The resolver that answers (`whoami.akamai.net`) is inside `dns.resolver_cidrs`, has a reverse name ending in `dns.resolver_ptr_suffixes`, or belongs to one of AdGuard Home's upstreams. With no tunnel and no AdGuard upstreams, the local network's resolver passes. On the router, a resolver in the same range as the upstream network's own fails; when that range is also an allowed one (the upstream network forwards to the same operator) it warns, because the two paths cannot be told apart | Behind a login page |
| Ad blocking | `dns-sinkhole` | Both | Health | `dns.control_domain` resolves (the positive control) and every `dns.ad_domains` name is blocked, through the system resolver and the router | `dns.ad_domains` is empty |
| iCloud Private Relay | `private-relay` | Both | Health | `dns.control_domain` resolves (the positive control) and `mask.icloud.com` and `mask-h2.icloud.com` are blocked, so Apple devices use the router's DNS | No internet |
| DNS reliability | `dns-reliability` | Both | Health | A burst of 40 lookups and 12 uncached ones all get an answer, with no SERVFAIL, and uncached answers are not slow | Not on the router's LAN |
| AdGuard settings | `dns-adguard` | Router | Health; a plain-DNS upstream is protection | AdGuard Home's rate limit is off or high enough, there is more than one upstream or a fallback, and no upstream sends DNS in plain text to a public resolver, including upstreams set for some names only (`[/example.org/]...`) and `sdns://` stamps for plain DNS | AdGuard Home is not installed |
| Plex direct names | `plex-direct` | Both | Health | The `plex.direct` name for the home server resolves to its address, so Plex connects directly instead of relaying | No tunnel, no `nas.host`, or an IPv6 `nas.host` |

## Home over Tailscale

Everything here except `tailnet-routes` and `tailscale-key` sends packets into your tailnet. Before
any of it, transmog makes one request that proves the path reaches your home: Plex's `/identity`
on `nas.host`, matched against `nas.plex_machine_id`, or, without Plex, your first `http` service
on a tailnet address with a `contains` text. A service on the router cannot be the proof: the
router answers whether or not the tunnel reaches home. Until the proof matches, the other probes
skip and say so.

| Name | ID | Runs on | Impact | A pass needs | Skips when |
|---|---|---|---|---|---|
| Home server ping | `nas-ping` | Both | Health | The home server answers. The method is shown: ICMP, or a TCP connect to the Plex port | No tunnel, no `nas.host`, or the path is not proven |
| Reached home | `plex-identity` | Both | Health; a different server at a subnet-routed address is protection | Plex answers with the pinned machine ID. Without one pinned, it passes and offers the ID in Settings | No tunnel, no `nas.host`, or the route to it does not go through the router or a tailnet interface |
| Tailscale access rules | `acl-blocked` | Both | Protection | Every port that must be blocked times out, while the Plex port, or without Plex the `http` service on a tailnet address with a pinned text (the positive control), connects. On the router this includes SSH on up to 12 other online devices of your own tailnet | No tunnel, neither `nas.host` nor an `http` service on a tailnet address with `contains`, nothing to test, or the path is not proven |
| Tailscale key | `tailscale-key` | Router | Protection | Tailscale is connected and its key does not expire, or has more than 14 days left | No tunnel, or Tailscale is not installed |
| Shared networks | `tailnet-routes` | Router | Protection | Tailscale is running, and no approved route of the router overlaps the upstream network | No tunnel, or Tailscale is not installed |
| (your service's name) | `svc-<name>` | Both | Health; a `blocked` probe is protection | What the probe asks for: a ping reply, an open port, an HTTP status and text, or a port that times out (see [configuration.md](configuration.md#your-own-services)) | The path is not proven, or a `blocked` probe has no open port on the same host to act as its control |

A refused connection in `acl-blocked` is not a pass: it means the access rules let the packet
through and nothing happened to be listening. Only a timeout counts as blocked.

On the router, service probes leave from its LAN address, as a phone's would. A service that
answers the router but not its LAN is reported as "router only" (see
[configuration.md](configuration.md#router-only-services)).

## Router security

These read the router's own configuration. Nothing is sent to the upstream network.

| Name | ID | Runs on | Impact | A pass needs | Skips when |
|---|---|---|---|---|---|
| Firewall to the WAN | `wan-exposure` | Router | Protection | The firewall config lets no listening service be reached from the upstream network, and nothing forwards from it: no port forward, no forwarding from the wan zone, no default forward policy of ACCEPT. A forwarding from wan into a Tailscale zone that does not masquerade is noted, not failed: a packet from the upstream network keeps its own address there, which the tailnet accepts only if the uplink's subnet is shared (`tailnet-routes` checks that). It reads the config, not the live rules: the wan zone's input policy and the rules whose source is `wan` or `*` | Never |
| Router identity | `wan-identity` | Router | Protection (warns, never fails) | The uplink's MAC is not the factory one (it is locally administered: randomized, cloned or set by hand) and the DHCP hostname does not name the router model. Whether the MAC changes between networks is not checked. An uplink whose network section cannot be found (a cellular modem, say) warns "hostname unknown" | Never |
| Remote access | `remote-access` | Router | Protection | GL's cloud management (GoodCloud) is off and no remote terminal (rtty) runs. A process list that cannot be read warns "unverified" | Not GL.iNet firmware |
| Wi-Fi security | `wifi-security` | Router | Protection | Every enabled access point uses WPA2 or WPA3 with a strong key, WPS is off, and a guest network keeps its clients apart. Keys are measured, never shown | The router has no Wi-Fi |
| Firmware | `firmware` | Router | Health | The model and firmware are ones transmog was verified on (today: GL-MT3000 on firmware 4.8) | Not GL.iNet firmware |

On a model or firmware that is not verified, the checks still measure real traffic; only the
explanations of GL's internals may not hold. `firmware` suggests running `transmog failtest` once.

## Speed

| Name | ID | Runs on | Impact | A pass needs | Skips when |
|---|---|---|---|---|---|
| Speed | `speed` | Both | Not in the headline | Download at or above `speed.min_4k_mbps`, and load adds no more than 100 ms of latency (more causes visible stutter) | It runs only when asked: the Speed test button, or `transmog run --speed` |

A speed test moves 50 to 150 MB, so it never runs on a schedule, and the page allows one every
2 minutes at most. A link too slow for 4K is flagged in the speed block, not in the headline.

## Without a tunnel, a config or GL.iNet firmware

- **No tunnel** (traffic mode resolves to `none`): `fail-closed`, `lan-leak`, `leak-watch`,
  `plex-direct`, `nas-ping`, `plex-identity`, `acl-blocked`, `tailscale-key` and `tailnet-routes`
  skip with "no tunnel configured". Everything else runs, and the egress checks report the public
  address instead of judging it.
- **Another VPN** (the router sends LAN traffic into a VPN that is neither a Tailscale exit node nor
  a WireGuard full tunnel, such as an OpenVPN client): the same checks skip and name that VPN's
  interface, and the headline reads "Not verified: another VPN is in use". The public address shown
  is the router's own; devices behind it may exit elsewhere.
- **No config:** checks that need a value you did not set skip and name it. `router_lan_ip` is found
  automatically on the router; a laptop assumes 192.168.8.1, the GL.iNet factory address.
- **Not GL.iNet firmware:** `remote-access` and `firmware` skip. The traffic mode comes from Tailscale,
  or from a WireGuard interface's own settings, instead of GL's, and there is no side switch.

## On a computer of its own

A Mac or Linux computer whose settings name no travel router is judged on its own
([reference.md](reference.md#on-a-computer-of-its-own)). It gets a short list of rows, and none of
the router's. "Approved" means an address in `exit_ips` (or `home_ip`, `home_ipv6_prefix`), which
`transmog setup` writes.

| Row | ID | A pass proves | A pass does not prove |
|---|---|---|---|
| Wi-Fi login page | `captive-portal` | Two services, Apple's and Google's, answered untouched, so nothing is in the way. Behind a login page, or with no internet, every other row that needs the internet is skipped with that reason | That no login page is waiting while a VPN is on: from inside a tunnel the network underneath cannot be seen |
| Default route | `tunnel-route` | The routing table sends traffic for the internet into a tunnel: on macOS an interface the system names `utun` or `ipsec`, on Linux a WireGuard or tun device. Two addresses are looked up, one in each half of the address space, so a VPN that took only half is caught as a split. Nothing is sent over the network | That every app follows the default route (an app can be set to bypass a VPN, or bind to the Wi-Fi interface), or what happens if the tunnel drops |
| Public IP | `egress-ipv4` | The route is a tunnel, each request to a service left this computer by that tunnel's interface, and at least two of three services, run by different operators, saw your traffic arrive from an address you approved | Anything about traffic that does not follow the default route |
| Public IP for UDP | `egress-udp` | The same over UDP (STUN), asked of three other services | The same |
| IPv6 | `egress-ipv6` | IPv6 cannot go around the tunnel: there is no IPv6 route, or the tunnel takes IPv6 and drops it, or it comes out at an approved address | That it stays so: a network that hands out IPv6 later changes the answer |
| DNS resolver | `dns-resolver` | The resolver that asks the internet on this computer's behalf is one you approved (`dns.resolver_cidrs`) | That lookups reach it privately, or what a browser with its own encrypted DNS does |
| Ad blocking | `dns-sinkhole` | Only with `dns.expect_filtered`: known ad domains are blocked while an ordinary name resolves | That every ad domain is blocked |
| iCloud Private Relay | `private-relay` | Only with `dns.expect_filtered`: your DNS blocks Private Relay's two names | Anything about this Mac's own Private Relay setting |
| Clock | `clock` | This clock is within a minute of the services' | |
| Speed | `speed` | Only with `--speed`: what was measured | |

How the rows are judged:

- **No pass without a tunnel.** At home with the VPN off, your address is the approved one and the
  rows still do not pass, because the route is not a tunnel. That is the false pass the Default
  route row exists to stop.
- **Tailscale's tunnel is named.** On a Mac every VPN's interface is called `utun` and a number.
  When the interface holds an address from the range Tailscale numbers its devices from, the rows
  say "utun4, Tailscale", and a Tailscale that is up without an exit node is said that way. It is
  read from this computer's own interfaces, nothing is sent for it, and no row is judged by it.
- **An interface transmog cannot classify is never a tunnel.** The headline is then "Not verified".
  An interface named `ppp` is never classified, because a VPN and a plain internet line both use
  that name. Neither is a Linux tap device, which is also the only network of many containers and
  virtual machines. Windows interfaces are not classified yet.
- **The answers are tied to the tunnel.** The routing table is read for a few sample addresses, and
  a VPN set to carry only some destinations could carry exactly those. So each answer from a
  service counts as "through the tunnel" only when its own connection left from the tunnel's
  interface. One that did not makes the route a split: "Not verified", never a pass. Setup applies
  the same rule before it offers an address.
- **IPv6 that goes around the tunnel is red**, whether or not anything is approved yet.
- **`dns-resolver` warns and never fails** on a computer: the resolver that answers changes with
  the network you are on, and a wrong one is reported, not blocked. With nothing approved it shows
  who answered: as a warning when a tunnel is in use or expected, and without judging it when no
  tunnel is expected.
- **Every address of the resolver is judged.** The lookup is answered in the address family the
  resolver used to ask, so a resolver that uses IPv4 and IPv6 is seen at an address of either, or
  of both, and which one can differ from run to run. Each address in the answer must be approved;
  one approved address does not vouch for another.
- **Clock, Ad blocking, iCloud Private Relay and Speed never change the headline.**
- **What is expected** is worked out on every run: `expected_egress` or `--expect` when set; else a
  tunnel on the default route is judged; else, with an exit address approved (IPv4 or IPv6), the
  tunnel counts as off (amber, "default route is not tunneled"); else no tunnel is expected (green, "No tunnel on
  this computer's default route", which claims nothing either way). Set `expected_egress` to `home`
  to make a missing tunnel a failure.
- **Nothing is tried twice.** The 10 second recheck is the router's; a run on a computer is one
  pass.

## The rules behind them

- **No pass without proof.** Every pass is backed by a positive control: something that shows the
  measurement itself worked. Without one the result is a warning, never a pass.
- **No single third party decides.** The public address needs at least two different operators to
  agree. Private, CGNAT and wrong-family answers are discarded. Too few answers, or disagreement, is
  "undetermined" (a warning).
- **IPv6 is decided locally first.** No IPv6 route is a pass, whatever the observers say.
- **Only probe your own gear.** Targets must be tailnet addresses, inside `tailnet_routes`, or the
  router, written as IP addresses, never names. Nothing on the tailnet is probed until the path is
  proven to reach home. The upstream network (hotel, cafe) is never scanned.
- **Blocked means a timeout.** A refused connection means the access rules let the packet through.
- **The headline claims only what a finished run proved** for the router's current setting. Direct
  mode and "no tunnel" are never "Protected".
- **Report, do not block.** Nothing that could cut the internet happens unless you turn it on.
