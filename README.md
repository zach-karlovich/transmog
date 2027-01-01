<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/icon-dark.svg"><img src="docs/images/icon-light.svg" alt="" height="30"></picture> transmog</h1>

**Is your travel router actually protecting you?** transmog is a small status page that lives on
your travel router. Every 15 minutes it checks whether your network is private and secure: where
your traffic really leaves, whether DNS is doing its job, what the hotel network can see, and, if
you send traffic home over Tailscale, that the tunnel holds. It is for anyone who carries an
OpenWrt router on the road and would rather know than hope.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/run-dark.gif">
  <img src="docs/images/run-light.gif" alt="The status page during a run: the verdict Protected with a sentence saying what was proven, a row of vitals with the speed flagged as below 4K, five check sections with 24-hour history strips, and one health problem listed apart from protection.">
</picture>

<sub>A run on the demo router. Each strip is the last 24 hours: a night on hotel Wi-Fi with one tunnel
drop (red), a gap while the router was off in transit, then a captive portal on arriving at a coffee
shop (amber). Speed history is grouped by the network it was measured on.</sub>

## What it checks

The page groups its checks into these sections. Every check is listed in [docs/checks.md](docs/checks.md).

| Section | What it looks at | Needs a tunnel |
|---|---|---|
| Internet connection | A login page (captive portal) in the way, and a clock that is right | No |
| Public IP and leaks | Your public IPv4, UDP and IPv6 address, agreed by independent services; whether traffic leaks around the tunnel now, between runs, or if the tunnel drops | Leak checks only |
| DNS | Which resolver answers behind the router's DNS, ad blocking, iCloud Private Relay, dropped or failed lookups, AdGuard Home settings | No |
| Home over Tailscale | Your home server answers, your own services answer, everything else is blocked, the router's Tailscale key is not about to expire | Yes |
| Router security | The firewall toward the upstream network, Wi-Fi encryption and WPS, vendor remote access, the MAC address the network sees, the firmware | No |
| This device | (laptop only) Its gateway is the travel router, its own VPN is off, its DNS goes to the router | No |
| Speed | Download, upload and latency against 1080p and 4K marks; only when you ask | No |

## Requirements

- **A router running OpenWrt.** GL.iNet firmware 4.x gets extras: the side switch and the short
  address http://transmog/. The GL.iNet Beryl AX (GL-MT3000) is the verified model.
- **A supported CPU:** arm64, armv7, mipsle, mips or amd64. The installer picks the right binary.
- **SSH access as root.** On GL.iNet routers the root password is the admin password.
- **A laptop on the router's LAN** with `ssh` and `curl` (macOS and Linux both work).
- **A tunnel is optional.** Without one, transmog still checks the router's own security and reports
  the public address your traffic leaves from.

## Install

From a laptop connected to the router, download the latest release and run its installer:

```sh
curl -fsSL https://github.com/zach-karlovich/transmog/releases/latest/download/transmog.tar.gz | tar xz && sh transmog/install.sh
```

It connects to `root@192.168.8.1` (the GL.iNet default). For another address, pass it:
`sh transmog/install.sh root@<router>`. You type the router password once. There is nothing to
configure: transmog finds the LAN address itself and starts checking right away.

<details>
<summary>Verify the download first (optional)</summary>

Each release publishes `SHA256SUMS` next to the archive:

```sh
base=https://github.com/zach-karlovich/transmog/releases/latest/download
curl -fsSLO $base/transmog.tar.gz -O $base/SHA256SUMS
shasum -a 256 -c SHA256SUMS        # or: sha256sum -c SHA256SUMS
tar xzf transmog.tar.gz && sh transmog/install.sh
```

</details>

From a checkout of this repository (needs Go): `make deploy ROUTER=root@<router>`.

## Open the page

On any device connected to the router, open **http://&lt;router LAN address&gt;:8088/**, for example
http://192.168.8.1:8088/. On GL.iNet routers **http://transmog/** works too.

The page never listens on the address the router has on the network it joins, and the router's
firewall keeps that network away from its other addresses. On a phone, choose **Add to Home
Screen**: it then opens full-screen, like an app.

## What you will see first

A fresh install with no tunnel reads **No tunnel: traffic exits directly**, with a line under it
such as **Router security: 2 issues**. That is expected: transmog reports where your traffic goes
and what in the router's own settings is worth a look. Click any row for what it saw and what a
pass needs.

| The headline says | It means | Do this |
|---|---|---|
| **Protected** | A finished run proved the router's own traffic exits at your home IP, no traffic from your devices was seen leaving outside the tunnel, and no protection check had a problem | Nothing. |
| **Protected, with warnings** | The router's traffic exits at home, but a protection check warned | Open the checks named under the headline. |
| **No tunnel: traffic exits directly** | No tunnel is set up. The upstream network and its provider can see where traffic goes | Nothing, if that is your plan. Fix what the security line lists. To change it, see [Send traffic home](#send-traffic-home-optional). |
| **Not protected: direct mode** | A tunnel is set up but the exit node is off (on GL.iNet, the side switch is toward the dot) | Move the switch away from the dot, or choose an exit node. |
| **Checking protection…** | The router was just set to send traffic home | Wait. It says Protected only once a run proves it. |
| **Checking…** or **Problem found, still checking…** | A run is in progress | Wait. The last result is shown below the headline. |
| **Not verified: …** | transmog cannot prove the claim yet: no expected traffic mode, no home IP, or the IP echo services disagreed | Follow the sentence under the headline. It names the setting. |
| **Not fully protected** | A protection check failed | Click the check named under the headline. |
| **Leak: traffic is leaving outside the tunnel** | Devices' traffic left through the upstream network instead of the tunnel | Check the tunnel. Read about the [kill switch](docs/configuration.md#kill-switch). |
| **Not protected yet: captive portal** | The network wants you to log in | Open any `http://` page on a device to get the login screen. With a tunnel, turn the exit node off first (side switch toward the dot), then back on. |
| **No internet on the uplink** | Nothing answers through the network the router joined | Check that network. With a tunnel, turning the exit node off tells a tunnel problem from a network problem. |
| **Not on the travel router** | (laptop) This laptop's gateway is a different router | Join the travel router's Wi-Fi. If the router is not at 192.168.8.1, set `router_lan_ip` in the laptop's config. |

Health problems, such as a home server that is asleep or slow DNS, never change the headline. They
are listed in their own block, so the headline stays about protection.

## Configure (optional)

Open **settings** in the page header. Anyone on the LAN can read it; saving needs the router admin
password. The password never crosses the network: the page answers a one-time challenge instead.

Worth setting first:

- **Traffic mode** (`expected_egress`): leave it on Auto unless transmog guesses wrong.
- **Home IP** (`home_ip`): your home's public address, so "Protected" can be proven.
- **Your services**: your own gear at home to check on every run, such as Home Assistant or a Pi.

Every option, the rules behind them and the sign-in details are in
[docs/configuration.md](docs/configuration.md).

## Send traffic home (optional)

The protection checks light up once traffic goes home through a Tailscale exit node:

1. At home, run Tailscale on a machine that is always on and advertise it as an exit node.
2. On a GL.iNet router, sign in to Tailscale in the admin page (Applications, Tailscale), turn on
   **Custom Exit Node** and pick your home machine. The side switch then turns it on and off: toward
   the dot turns the exit node off and remembers it, away from the dot turns the remembered one back
   on. Setting **Exit node** in Settings pins which one the switch turns on.
3. In Settings, set **Home IP**. Or run `ssh root@192.168.8.1 transmog setup` while the exit node is
   on: it measures your home IP and finds a Plex server for you to confirm.

Then transmog compares your public address with home, watches for traffic leaking around the
tunnel, and, with a home server or services configured, checks your Tailscale access rules. See
[docs/configuration.md](docs/configuration.md#sending-traffic-home) for access rules and other routers.

## Try it without a router

```sh
go run ./cmd/transmog demo                         # then open http://127.0.0.1:8088/
go run ./cmd/transmog demo --scenario unconfigured # also: home (the default), direct
```

The demo serves the real page with a made-up router behind it. Nothing is probed, so it is safe for
screenshots.

## Update and remove

**Update** by running `install.sh` from a newer release, exactly as you installed. Your config is
kept. **Remove** with:

```sh
sh transmog/install.sh --uninstall           # add root@<router> for another address
```

Uninstalling keeps `/etc/transmog` (config and journal). Delete it on the router to remove those too.

## Privacy and security

transmog has no telemetry and sends nothing to the author. On each run it asks a few public IP echo
services (and STUN servers) for your public address, and looks up a handful of DNS names. The page
listens only on the router's LAN address and its tailnet address, never on the network it joins.
[docs/privacy.md](docs/privacy.md) lists everything it contacts and stores;
[SECURITY.md](SECURITY.md) has the threat model and how to report a problem.

## Going further

| | |
|---|---|
| [Configuration](docs/configuration.md) | Every option, traffic modes, Settings sign-in, your own services, the kill switch |
| [Checks](docs/checks.md) | Every check, what a pass needs, when it skips, and the rules behind them |
| [Reference](docs/reference.md) | Commands and flags, the page and its safeguards, the installer, building |
| [Privacy](docs/privacy.md) | What transmog contacts and what it keeps |
| [Contributing](CONTRIBUTING.md) | Building, testing, a stock OpenWrt VM, the style rules |
| [Security](SECURITY.md) | Threat model and reporting a vulnerability |
| [Changelog](CHANGELOG.md) | What changed in each release |

## Why the name

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/box-dark.svg">
  <img src="docs/images/box-light.svg" alt="An upside-down cardboard box with a dial and an arrow drawn on its side" height="120">
</picture>

It is named after Calvin's Transmogrifier: a cardboard box that turns whoever steps inside into
whatever the dial says, a tiger, an eel. A travel router is also a box with a promise: it should turn
a hotel connection into your home connection. transmog checks that the transformation actually took.

An homage only: Calvin and Hobbes is by Bill Watterson; this project is not affiliated.

## License

MIT, see [LICENSE](LICENSE).
