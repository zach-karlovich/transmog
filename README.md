# transmog

**Is your travel router actually protecting you?** transmog checks every 15 minutes and shows the
answer on a page served by the router.

It runs on a GL.iNet travel router that sends your traffic home over Tailscale, and answers:

| Question | How it knows |
|---|---|
| Does my traffic come out at home? | Several independent IP echo services must agree |
| Is anything leaking around the tunnel? | IPv6, UDP, DNS, Tailscale restarts, live connections |
| Is DNS doing its job? | Your resolver answers, and ads are blocked |
| Can the router reach home, and only what it should? | Plex and your own services answer; everything else is blocked |

```
  TUNNEL
  ✓  egress-ipv4     203.0.113.10
  ✓  egress-udp      203.0.113.10
  ✓  fail-closed     in tunnel (kill switch off)
  ✓  lan-leak        0 of 11 flows via WAN

  19 passed  ·  0 warnings  ·  0 failed  ·  3 skipped
```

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
3. **Open http://192.168.8.1:8088.** Everything should pass. Click anything that does not.

From a checkout instead of a release: `make deploy-beryl` (needs Go).

## Everyday use

| The page says | Do this |
|---|---|
| **Protected.** | Nothing. |
| **Not protected yet: captive portal** | Flip the side switch toward the dot, open any `http://` page on a device to log in, flip it back. |
| **No internet on the uplink** | Flip toward the dot. If pages load, the tunnel is down; if not, the network is. Recent changes shows when. |
| Anything else | Click the check: it says what it saw and what a pass needs. |

**The side switch:** away from the dot, traffic exits at home. Toward the dot, it goes direct.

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
