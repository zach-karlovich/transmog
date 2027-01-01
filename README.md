<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/icon-dark.svg"><img src="docs/images/icon-light.svg" alt="" height="30"></picture> transmog</h1>

**A second opinion for your travel router.**

Hotel Wi-Fi is someone else's network. A travel router is supposed to fix that: it joins, and
everything behind it goes out through a connection you trust. Then it sits behind the TV showing
one green light, which means the light works.

Is your travel router actually protecting you? I wanted to know, so I wrote transmog. It is a small
status page that lives on the router and checks, every 15 minutes, what is really going on: where
your traffic leaves, who answers your DNS, what the hotel network can reach, and, if you send
traffic home over Tailscale or WireGuard, whether the tunnel held. It is for anyone who packs an
OpenWrt router next to the toothbrush and would rather know than hope.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/run-dark.gif">
  <img src="docs/images/run-light.gif" alt="The status page in three captioned steps. First, the page as the last run left it: the verdict Protected, a row of vitals, and five check sections with 24-hour history strips. Second, the pointer presses Run checks, the headline changes to Checking and each section is checked again. Third, the verdict is Protected again, with a sentence saying what this run proved.">
</picture>

<sub>A run on the demo router, slowed down a little: the pointer presses <b>Run checks</b>, every check
runs again, and the headline says what the run proved. Each strip is the last 24 hours: a night on
hotel Wi-Fi with one tunnel drop (red), a gap while the router rode in a bag, then a login page at a
coffee shop (amber).</sub>

## What it checks

| Section | What it looks at | Needs a tunnel |
|---|---|---|
| Internet connection | A login page (captive portal) in the way, and a clock that is right | No |
| Public IP and leaks | Your public IPv4, UDP and IPv6 address, agreed by independent services; whether traffic leaks around the tunnel now, between runs, or if the tunnel drops | Leak checks only |
| DNS | Which resolver answers behind the router's DNS, ad blocking, iCloud Private Relay, dropped or failed lookups, AdGuard Home settings | No |
| Home over Tailscale | Your home server answers, your own services answer, everything else is blocked, the router's Tailscale key is not about to expire | Yes |
| Router security | The firewall toward the upstream network, Wi-Fi encryption and WPS, vendor remote access, the MAC address the network sees, the firmware | No |
| This device | (laptop only) Its gateway is the travel router, its own VPN is off, its DNS goes to the router | No |
| Speed | Download, upload and latency against 1080p and 4K marks; only when you ask | No |

Every check, what a pass proves and what it does not, is in [docs/checks.md](docs/checks.md).

Two rules shape all of it:

- **No pass without proof.** A check passes only when it can show that its own measurement
  worked. Otherwise it warns.
- **Report, don't block.** Nothing that can cut your internet happens silently. A router that
  kills the Wi-Fi to make a point gets unplugged, so the kill switch is there, and it stays off
  until you turn it on.

## What you need

- **An OpenWrt router** with an arm64, armv7, mipsle, mips or amd64 CPU; the installer picks the
  binary. GL.iNet firmware 4.x gets extras: the side switch and the short address
  http://transmog/. The Beryl AX (GL-MT3000) is the one I travel with and test on; stock OpenWrt is
  tested in a VM.
- **Root SSH from a laptop on the router's LAN**, with `ssh` and `curl` (macOS or Linux). On
  GL.iNet routers the root password is the admin password.
- **No tunnel required.** Without one, transmog still checks the router's own security and reports
  the public address your traffic leaves from.

## Install

From a laptop connected to the router, download the latest release and run its installer:

```sh
curl -fsSL https://github.com/zach-karlovich/transmog/releases/latest/download/transmog.tar.gz | tar xz && sh transmog/install.sh
```

It connects to `root@192.168.8.1`, the GL.iNet default. For another address:
`sh transmog/install.sh root@<router>`. You type the router password once, and that is the whole
setup: transmog finds the LAN address itself and starts checking.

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
http://192.168.8.1:8088/. On GL.iNet routers **http://transmog/** works too. On a phone, **Add to
Home Screen** makes it open full-screen, like an app.

The page never listens on the address the router has on the network it joins, and the router's
firewall keeps that network away from its other addresses.

## Reading the headline

A fresh install with no tunnel reads **No tunnel: traffic exits directly**, with a line under it
such as **Router security: 2 issues**. That is the expected start, not a scolding: the page says
where your traffic goes and which of the router's own settings deserve a look. Click any row for
what it saw and what a pass needs.

| The headline says | It means | Do this |
|---|---|---|
| **Protected** | A finished run proved the router's own traffic exits at your home IP, no traffic from your devices was seen leaving outside the tunnel, and no protection check had a problem | Nothing. |
| **No tunnel: traffic exits directly** | No tunnel is set up. The upstream network and its provider can see where traffic goes | Nothing, if that is your plan. Fix what the security line lists. To change it, see [Send traffic home](#send-traffic-home-optional). |
| **Not protected: direct mode** | A tunnel is set up but the exit node is off (on GL.iNet, the side switch is toward the dot) | Move the switch away from the dot, or choose an exit node. |
| **Not fully protected** | A protection check failed | Click the check named under the headline. |
| **Leak: traffic is leaving outside the tunnel** | Devices' traffic left through the upstream network instead of the tunnel | Check the tunnel. Read about the [kill switch](docs/configuration.md#kill-switch). |

[Every headline](docs/reference.md#every-headline) is in the reference, and each one says what it
needs in the sentence under it.

Health problems, such as a home server that is asleep or slow DNS, never change the headline. They
get a block of their own. A page that cries wolf gets ignored, and then so does the router.

## Send traffic home (optional)

The protection checks light up once traffic goes home through a Tailscale exit node:

1. At home, run Tailscale on a machine that is always on and advertise it as an exit node.
2. On a GL.iNet router, sign in to Tailscale in the admin page (Applications, Tailscale), turn on
   **Custom Exit Node** and pick that machine. The side switch then turns it off (toward the dot)
   and back on (away from it).
3. Open **settings** in the page header and set **Home IP**, so "Protected" can be proven. Or run
   `ssh root@192.168.8.1 transmog setup` while the exit node is on, and it measures your home IP
   for you.

Plain WireGuard works too. Turn on the router's own WireGuard client, pointed at home, instead of
step 2, and transmog checks that tunnel the same way. The
[details](docs/configuration.md#wireguard-instead-of-tailscale) are short.

Settings is also where you list your own gear at home, such as Home Assistant or a Pi, to check on
every run. Anyone on the LAN can read it; saving needs the router admin password, which never
crosses the network. Every option, access rules and other routers are in
[docs/configuration.md](docs/configuration.md).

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

transmog has no telemetry and sends nothing to me. On each run it asks a few public IP echo
services (and STUN servers) for your public address, and looks up a handful of DNS names.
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

<p align="center">
  <img src="https://static.wikia.nocookie.net/candh/images/9/96/Transmogrifier.png/revision/latest?cb=20060321211524" alt="The Transmogrifier, from Calvin and Hobbes">
</p>
<p align="center"><sub>The Transmogrifier. <i>Calvin and Hobbes</i> © Bill Watterson. Image from
<a href="https://calvinandhobbes.fandom.com/wiki/File:Transmogrifier.png">the Calvin and Hobbes Wiki</a>.</sub></p>

It is named after Calvin's Transmogrifier: a cardboard box that turns whoever steps inside into
whatever the dial says, a tiger, an eel. A travel router is also a box with a promise: it should turn
a hotel connection into your home connection. transmog checks that the transformation actually took.

An homage only: Calvin and Hobbes is by Bill Watterson; this project is not affiliated.

## License

MIT, see [LICENSE](LICENSE).
