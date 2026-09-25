# Changelog

Versions follow `vMAJOR.MINOR.PATCH`. Until 1.0, a minor version may change the config or the
report format; the notes say how to move over.

## Unreleased

- **The headline never claims more than a run proved:** "Not protected: direct mode" whenever the
  side switch is toward the dot (or no exit node is set), however clean the run; before this, a direct
  run read "Protected, with warnings". The page follows GL's exit node setting and the switch live,
  so a flip changes the headline within seconds instead of after the next run; a flip back to home
  reads "Checking protection…" until a run proves it. During a run the headline reads "Checking…"
  (or "Problem found, still checking…" as soon as a check fails) with the last result below it, and
  before the first run "Waiting for the first run." The terminal and the journal use the same titles
  ("Protected", "Protected, with warnings"; "Not verified" when no profile is set).
- **http://transmog/:** `install.sh` gives the page a short name on the LAN (an /etc/hosts line, which AdGuard answers from, plus a server
  block in GL's web server; checked with `nginx -t` first). `--uninstall` removes both.
- **`transmog demo` has a side switch:** `kill -USR1 <pid>` flips it.
- **`transmog run` over ssh on the router uses the installed config:** without `--config` and with
  no `config.local.json` in the current directory, run and serve now read `/etc/transmog/config.json`
  instead of silently falling back to defaults (which made the egress checks warn that `home_ip`
  was unset).
- **The headline is about protection only:** speed no longer turns it to "with warnings"; a slow
  link is flagged in the speed block, where it matters for streaming.
- **GitHub link** in the page footer and the help panel.
- **Problems stand out on the status page:** a row that needs a look carries a status rule down
  its left edge and a faint wash of its color; the speed block gets the same mark as a check row;
  names in the verdict ("Needs a look: ...") link to their rows. Every text color now meets WCAG AA
  in both themes (secondary text was 2.4:1 in light mode), and the OS "increase contrast" setting
  gets a stronger palette.
- **Cloudflare counts as an expected resolver** by default, next to Quad9, so a second upstream at
  cloudflare-dns.com does not fail `dns-resolver`.
- **DNS reliability** (`dns-reliability`, `dns-adguard`): a burst of 40 lookups plus a short series
  of uncached ones against the router's DNS, reporting silent drops, SERVFAIL and slow answers
  separately. On the router, AdGuard's settings are read for the two that fail silently: a rate limit
  the whole LAN shares (AdGuard's default of 20 q/s drops the excess with no reply) and a single
  upstream with no fallback (each upstream error reaches apps as SERVFAIL).
- **Status page, denser:** a vitals row under the headline (expected egress, uplink Wi-Fi with band
  and signal, exit IP, resolver, home latency, last speed); one row per section with its history;
  history strips on a true 24 hour time axis; a chronograph while a run is live.
- **Speed:** bars against the configured 1080p and 4K marks, scaled to the current test; latency as
  idle plus what load adds, with a stutter mark; a per-network history. Each test records its uplink
  and whether it went through home, and the last 48 tests are kept apart from run history.
- **Uplink in every report:** interface, gateway, and for Wi-Fi the network name, band and signal
  (read natively on the router). The journal names the Wi-Fi network; `page.mask_ips` masks it.
- **Settings page** (`#settings`): the running config as a form, readable by anyone on the LAN
  (masked like the page). Editing needs the router admin password, checked by challenge-response so
  it never crosses the network; saves are validated exactly as at startup, keep `config.json.bak`
  for one-click restore, and apply without a restart.
- **Your own services** (`services`, checks `svc-<name>`): ping, tcp, http and must-be-blocked
  probes for your own gear, under the same safety rules as the Plex checks. Without Plex, an http
  service with a pinned text proves the path reaches home. On the router, probes leave from the LAN
  address, and a service that answers the router but not its LAN is reported as "router only".
- **`transmog demo`:** the status page with a made-up router (a day of history, three networks,
  simulated runs), for trying transmog without a router. The README animation is recorded from it
  (`make demo-gif`).
- **Home screen:** the page has a web app manifest and icon, so Add to Home Screen opens it
  full-screen with the transmog icon.
- **README:** a quick start, one animated figure of a run, and details moved to `docs/`.
- **Config:** new `services` list. Existing configs load unchanged.

## v0.1.0 (2026-09-24)

First version meant for more than one router.

- **Setup without editing JSON:** `transmog setup` on the router discovers the LAN address and MAC,
  the exit node, the home IP and the NAS (via Plex's identity), keeping anything already configured.
- **Install from a release:** `make release` builds archives with checksums; `sh install.sh` installs
  or updates from a laptop, runs setup on a first install, and `--uninstall` removes it. Updates no
  longer overwrite the router's config.
- **Side switch:** away from the dot turns the exit node on (home), toward the dot turns it off
  (direct, for captive portals). Models without a switch are supported without it.
- **Leak checks on the router:** `fail-closed` (routing if Tailscale drops), `lan-leak` (live
  connections leaving via the WAN), `tailnet-routes`, `egress-udp`, `captive-portal` (pauses internet
  checks behind a login page), `clock`, `wan-exposure`, `wan-identity`, `remote-access`, `firmware`.
- **Kill switch, opt-in** (`kill_switch`): drops LAN traffic while Tailscale is down instead of letting
  it use the hotel link. `transmog failtest` proves either behavior with live traffic.
- **Status page:** collapsed sections, a tab icon that shows the verdict, a Help panel with one line per
  check and the useful commands, recent changes kept across reboots, and `page.mask_ips` for a router
  lent to someone else.
