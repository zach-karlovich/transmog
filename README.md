<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/icon-dark.svg"><img src="docs/images/icon-light.svg" alt="" height="30"></picture> transmog</h1>

**Is your travel router actually protecting you?** transmog checks every 15 minutes and shows the
answer on a page served by the router.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/run-dark.gif">
  <img src="docs/images/run-light.gif" alt="The status page during a run: the verdict Protected, a row of vitals, five check sections with 24-hour history strips, and speed bars against the 1080p and 4K marks, with the download row flagged as too slow for 4K.">
</picture>

<sub>A run on the demo router. Each strip is the last 24 hours: a night on hotel Wi-Fi with one tunnel
drop (red), a gap while the router was off in transit, then a captive portal on arriving at a coffee
shop (amber). Speed history is grouped by the network it was measured on.</sub>

It runs on a GL.iNet travel router that sends your traffic home over Tailscale, and answers:

| Question | How it knows |
|---|---|
| Does my traffic come out at home? | Several independent IP echo services must agree |
| Is anything leaking around the tunnel? | IPv6, UDP, DNS, Tailscale restarts, live connections |
| Is DNS doing its job? | Your resolver answers, and ads are blocked |
| Can the router reach home, and only what it should? | Plex and your own services answer; everything else is blocked |

**Try it without a router:** `go run ./cmd/transmog demo`, then open http://127.0.0.1:8088. Made-up
data; nothing is probed.

## Quick start

**You need** a GL.iNet router on firmware 4.x (arm64; the Beryl AX is verified), signed in to
Tailscale, with an exit node at home.

1. **Prepare the router.** In the GL admin page: set an admin password, sign in to Tailscale, and turn
   on **Custom Exit Node** (Applications, Tailscale).
2. **Install** from a laptop on the router's Wi-Fi, in the unpacked release:

   ```sh
   sh install.sh
   ```

   It asks for the admin password, installs, then finds your exit node, home IP and NAS for you to
   confirm.
3. **Open http://transmog/** on any device on the router's Wi-Fi (or http://192.168.8.1:8088). Everything
   should pass. Click anything that does not.

From a checkout instead of a release: `make deploy-beryl` (needs Go).

## Everyday use

| The page says | Do this |
|---|---|
| **Protected.** | Nothing. |
| **Not protected: direct mode.** | Expected while the side switch is toward the dot. Move it away from the dot to send traffic home. |
| **Checking protection…** | The switch just moved to home. Wait for the run; the page says Protected only once it is proven. |
| **Checking…** | A run is in progress; the last result is in the line below. |
| **Not protected yet: captive portal** | Flip the side switch toward the dot, open any `http://` page on a device to log in, flip it back. |
| **No internet on the uplink** | Flip toward the dot. If pages load, the tunnel is down; if not, the network is. Recent changes shows when. |
| Anything else | Click the check: it says what it saw and what a pass needs. |

**The side switch:** away from the dot, traffic exits at home. Toward the dot, it goes direct.

**On your phone,** open the page and choose Add to Home Screen: it opens full-screen, like an app.

**Update** by running `sh install.sh` from a newer release; your config is kept.
**Remove** with `sh install.sh --uninstall`.

## Going further

| | |
|---|---|
| [Configuration](docs/configuration.md) | Settings page, your own services (Home Assistant, a Pi), kill switch, lending the router |
| [Checks](docs/checks.md) | Every check, what a pass means, and the rules behind them |
| [Reference](docs/reference.md) | Commands, running from a laptop, how the page stays safe, building |

## License

MIT, see [LICENSE](LICENSE).
