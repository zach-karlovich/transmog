# Reference

## Commands on the router

Over `ssh root@192.168.8.1`:

| Command | What it does |
|---|---|
| `transmog run -v` | Run every check now, with all details |
| `transmog setup` | Rediscover and update the config |
| `transmog failtest` | Stop Tailscale for 20 s while you browse, and report anything that leaks |
| `transmog killswitch` | Apply the kill switch setting now |
| `/etc/init.d/transmog kick` | Ask for a run now (`restart` restarts the service) |
| `logread -e transmog` | Service log since boot |
| `cat /etc/transmog/journal.log` | Recent changes, kept across reboots |

## The demo

`transmog demo` serves the status page with a made-up router behind it: a day of history, a speed
history across three networks, and a view-only Settings page. Runs and speed tests are simulated, so
nothing is probed. Use it to try transmog, to work on the page without a router, or for screenshots
that contain nothing personal.

```sh
go run ./cmd/transmog demo            # then open http://127.0.0.1:8088
```

## Running from a laptop

A laptop on the router's Wi-Fi adds checks only a client can make: its gateway, its own VPN, its DNS.

```sh
make build
scp -O root@192.168.8.1:/etc/transmog/config.json config.local.json
./bin/transmog run --config config.local.json
```

| Flag | Purpose |
|---|---|
| `--expect home\|direct` | Expected egress (a laptop cannot see the switch) |
| `--speed` | Also measure speed (about 15 s and 50 to 150 MB) |
| `-v` | Every detail, and the router-only checks |
| `--config`, `--out`, `--scope` | Config file, report directory, force client or router |

Exit code: `0` nothing failed, `1` something failed, `2` usage or config error.

## The status page

- **Where:** port 8088 on the router's LAN address and its tailnet address. Never on the network it
  joins. On the LAN it is also **http://transmog/**: `install.sh` adds the names `transmog` and
  `transmog.lan` to the router's /etc/hosts (AdGuard and dnsmasq both answer from it) and a server block to GL's
  web server that forwards only those names to port 8088, so the GL admin UI is unchanged. A browser
  may treat a bare `transmog` as a search; type `transmog/` or the full `http://transmog/`.
- **What the headline claims:** only what a finished run proved for the router's current setting.
  The page reads GL's exit node setting and the side switch every 2 s, so a flip toward the dot reads
  "Not protected: direct mode" at once, and a flip back reads "Checking protection…" until a run
  proves it. During any run the headline says "Checking…" with the last result underneath.
- **When it runs:** at start, every 15 minutes, when the uplink or tunnel changes, every 30 s behind a
  login page, and from the page.
- **Safe in a browser:** unknown Host headers are refused (DNS rebinding), changes need a custom header
  (cross-site forgery), and a strict content policy loads nothing from elsewhere. The browser's address
  forwarded by the router's web server (`X-Real-IP`) is believed only on connections from the router
  itself.
- **Storage:** run history lives in RAM (`/tmp/transmog`, lost on reboot). Recent changes live on flash
  (`/etc/transmog/journal.log`, about 32 KB) as evidence after an outage.
- **Cost on a Beryl AX:** about 0.25 s of CPU and 50 KB of traffic per run (5 MB a day), 15 MB of RAM,
  a 7.5 MB binary.

`transmog serve` flags, for the init script:

| Flag | Default |
|---|---|
| `--listen addr:port` | the LAN and tailnet addresses, repeatable |
| `--interval` | `15m` (raise it if data is metered) |
| `--keep` | `96` runs |
| `--journal` | `/etc/transmog/journal.log` |

## Building

Needs Go 1.27+. Works with macOS's make 3.81.

```sh
make test            # vet (darwin and linux/arm64), gofmt, go test -race
make build           # this machine
make deploy-beryl    # build and install on BERYL=root@192.168.8.1
make release         # archives per architecture and SHA256SUMS in dist/release
make demo            # the demo page
make demo-gif        # re-record the README animation (needs Chrome, Node 22+, ffmpeg)
```

One CGO-free binary; dependencies are the standard library plus `golang.org/x/net` and
`golang.org/x/sys`. Changes are in [CHANGELOG.md](../CHANGELOG.md).
