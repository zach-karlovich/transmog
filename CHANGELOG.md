# Changelog

Versions follow `vMAJOR.MINOR.PATCH`. Until 1.0, a minor version may change the config or the
report format; the notes say how to move over.

## Unreleased

transmog now also runs on a computer of its own, not only on the router and the laptop behind it.
On the router, which checks run and what a headline says are unchanged. Two things change for
everyone: the exit code of `transmog run`, and a laptop with no travel router in its settings.

- **A computer of its own:** on a Mac or a Linux computer whose settings name no travel router,
  `transmog run` checks whether that computer's traffic really leaves through your VPN or exit
  node: the default route must lead into a tunnel, two services must agree on an exit address you
  approved, over TCP and UDP, and IPv6 must have no route or an approved exit. The result is one
  screen: the headline, a sentence, a row per check and what to do. Six new headlines, listed in
  [docs/reference.md](docs/reference.md); [docs/checks.md](docs/checks.md) says what each pass
  proves and does not. Nothing is saved unless you pass `--out`. A settings file that does not load
  stops the run there (exit code 2) instead of being replaced by the defaults, because the settings
  say what you approved. On Windows it builds but has not been run, and the route reads as "Not
  verified" until its interfaces can be classified.
- **`transmog setup` on a computer** asks two questions (approve the address your traffic comes
  out at, approve the DNS resolver that answers) and writes the settings file. You do not have to
  know either address: it shows what it sees, and `?` at a question explains how to decide. It
  never offers an exit address to approve while your traffic is not going into a tunnel. The first `transmog run` offers it, once, and only to a
  person at a terminal. New settings: `exit_ips` and `dns.expect_filtered`.
- **The DNS resolver is judged at every address it answers from** on a computer. A resolver that
  uses IPv4 and IPv6 is seen at an address of each, and which one can differ between runs. Setup
  shows and approves them together, and says what an address shows: the same as your exit, this
  computer's own (it does its own lookups), or inside this network. Such a resolver is approved at
  that address alone (for IPv6, its network), not as a range that also holds other people's
  networks: when the address changes, the run shows it and setup asks again. The first question no
  longer assumes the computer has a VPN.
- **`transmog config`** shows the settings in plain words and where the file is.
- **Help you can use:** `transmog help` fits one screen and lists only the commands that work
  where you are; `transmog help run` explains a command and its options; `transmog help headlines`,
  `checks`, `settings`, `scripts` and `privacy` are topics; `transmog help untunneled` explains one
  headline. `transmog run help` shows the same page as `transmog help run`. A mistyped command or
  option gets a suggestion, and a stray word is a mistake (`transmog run now` used to start a run).
- **A little color** in setup and help on a terminal: bold questions and headings, and a color
  for what you can type. None in a pipe, with `NO_COLOR` or with `TERM=dumb`, and no word depends
  on it.
- **Tailscale's tunnel is named** on a computer. A Mac calls every VPN's interface `utun` and a
  number; when the interface holds one of Tailscale's own addresses the result says "utun4,
  Tailscale", and a Tailscale that is up with no exit node in use is said in those words.
- **A service that did not answer in time** reads "timed out" in a check's details, on the router
  too, in place of the library's wording.
- **Changed: exit codes follow the headline,** in every mode: `0` green, `1` red, `3` amber, `2`
  could not run. Until now `run` exited `1` when any check failed and `0` otherwise, so a script
  that tests for `0` now stops on amber (not verified, direct mode, warnings) as well.
- **Changed: a laptop with no travel router in its settings** is judged as a computer of its own.
  Until now it was checked as if it sat behind a router at 192.168.8.1. To keep that, set
  `router_lan_ip` or `router_mac` in its settings, or pass `--scope client`. `transmog serve` on
  such a laptop does not start until the page for computers arrives in 0.5.0. A laptop whose
  settings file has a mistake in it now gets exit code 2 and the list of problems from
  `transmog run`, where it used to run with the defaults; `--scope client` keeps the old way.
- **New options for `run`:** `-q`/`--quiet` prints only the headline, and `--verbose` is the long
  form of `-v`.

The groundwork under it:

- **Help is no longer an error:** `transmog help`, `--help` and `-h` print on standard output and
  exit 0, and `transmog help run` or `transmog run --help` does the same for one command. Before,
  all of them went to standard error with exit code 2, like a mistake. A mistake still exits 2.
- **Your own config file on a laptop:** without `--config` and without a `config.local.json` in
  the current directory, a laptop reads `~/.config/transmog/config.json`
  (`%AppData%\transmog\config.json` on Windows; on macOS and Linux an absolute
  `XDG_CONFIG_HOME` moves it). The note about a missing config names that file.
  `config.local.json` still wins where there is one, and the router reads what it always did.
- **For scripts, two new fields in the JSON report:** `schema` (1) and `verdict.code`, a short
  name for the headline such as `protected`, `warnings` or `leak`, which stays the same when a
  headline is reworded. The list is in [docs/reference.md](docs/reference.md). Nothing is removed.
- **The compiler is pinned:** `go.mod` names it (`toolchain go1.27.5`) and every make target
  builds with exactly that one, so a build on your machine and a build in CI are the same build.
  A different Go fetches it the first time; `GOTOOLCHAIN=local make ...` uses the installed one.
  `make release` and CI refuse any other (`make check-go`).
- **More is checked on every push:** the 10 MiB limit on router binaries (`make size`, until now
  only at release), a compile for macOS and Windows on both CPUs (`make build-computer`), and
  `go vet` for Windows. Two tests pin the list of checks and every headline, so that the router's
  behavior cannot change unnoticed.
- **`transmog version --help`** prints its usage line. It used to print the version.
- **Speed bar labels no longer overlap:** in a window between phone and full width (about 705 to
  850 px) the bar had no room left, so "1080p" printed over "4K" and the scale ran into the history
  chart. The bar now drops under the number when its column is narrow. The labels are also measured
  on screen: when two marks are too close for both labels, only the higher one is labeled, at any
  width. Before, a fast link could overlap them on a phone.

## v0.3.0 (2027-01-01)

The first public release. It carries everything listed under v0.2.0 in
[CHANGELOG.md](CHANGELOG.md), which was never published on its own, and adds WireGuard: a router
that sends traffic home through its own WireGuard client is now checked, where v0.2.0 could only
say "another VPN is in use".

**Moving over:** nothing to do. Configs load unchanged, and a Tailscale setup behaves as before.
A router that showed "Not verified: another VPN is in use" for a WireGuard full tunnel now shows
real results; set `home_ip` if it is not set yet. A router with a WireGuard client that is set up
but turned off, and Tailscale off, now reads "Not protected: direct mode" where it read "No
tunnel"; set `expected_egress` to `none` if that client is only left over.

- **The router's WireGuard client is a tunnel transmog verifies:** on GL.iNet firmware 4.8 or newer
  (VPN, WireGuard Client) and on stock OpenWrt (a `wireguard` interface that routes all IPv4).
  Nothing goes in the config for it. The traffic mode follows the client's own on/off setting: on
  is `home`, off is `direct`. A Tailscale exit node, when one is set, is still the tunnel.
- **Egress is measured through the tunnel:** the public IP probes are bound to the WireGuard
  interface, so a pass means traffic sent into the tunnel exits at `home_ip`, and a dead tunnel
  gives "undetermined", never the upstream network's address.
- **New check `wireguard`:** reads the tunnel's state from the kernel and fails when it has not
  renewed its keys with home in the last three minutes. No key is ever kept, shown or logged.
- **`fail-closed` reads the WireGuard tunnel's routes,** and on GL.iNet the tunnel's "Block Non-VPN
  Traffic" setting. `lan-leak` and `leak-watch` judge a WireGuard tunnel as they judge Tailscale.
- **The uplink is found behind a full tunnel:** stock OpenWrt gives the WireGuard interface the
  default route; the uplink is then read from the route to the tunnel's endpoint.
- **New headline "No internet through the tunnel":** on stock OpenWrt the router's own traffic
  rides the tunnel, so silence there no longer reads as "No internet on the uplink".
- **Not yet:** home servers and services are not probed through a WireGuard tunnel, one tunnel is
  checked (several GL.iNet VPN clients on at once read "another VPN is in use"), and GL.iNet
  firmware older than 4.8 still shows a WireGuard client as another VPN. See
  [docs/checks.md](docs/checks.md#with-a-wireguard-tunnel).
- **Tested on** stock OpenWrt 25.12 with a live tunnel, and on a copy of GL.iNet 4.8.1's VPN
  routing rebuilt from the firmware's own scripts. It has not yet run on a GL.iNet router with a
  live WireGuard tunnel.

## v0.2.0 (2027-01-01, shipped as part of v0.3.0)

Prepared as the first public release and shipped inside v0.3.0. transmog now installs on any
OpenWrt router, not only the GL.iNet Beryl AX, and is useful without a tunnel or a config.

**Moving over:** existing configs load unchanged, and an update never touches the router's config.
The check `on-beryl` is now `on-router` (and the report key `off_beryl` is `off_router`); stored
runs with the old names still load. `make deploy-beryl` and friends are now `make deploy`,
`make uninstall` and `make build-router` (the old names still work).

- **Works without a tunnel:** with no Tailscale exit node and no config, transmog checks the
  router's own security and privacy settings and reports the public IP traffic leaves from. The
  tunnel checks skip, saying what they need, until a tunnel is configured.
- **Another VPN is named, not mistaken for none:** when the router sends LAN traffic into a VPN
  transmog does not check (GL.iNet's WireGuard or OpenVPN client, or any `wg`, `tun` or `ovpn`
  interface), the headline reads "Not verified: another VPN is in use" instead of "No tunnel:
  traffic exits directly", and the egress checks say the address shown is the router's own.
- **No config needed:** on the router its LAN address is found automatically (a laptop assumes the
  GL.iNet address 192.168.8.1 unless `router_lan_ip` says otherwise), and a missing or broken
  config no longer stops the service: it runs with defaults and the page says what to fix.
- **Install on any OpenWrt router:** `sh install.sh` opens one ssh connection (one password
  prompt), picks the binary for the router's CPU (arm64, armv7, mipsle, mips or amd64), and adds
  the GL.iNet extras (side switch, http://transmog/) only on GL firmware. It no longer prompts
  during install (`--setup` runs the guided setup) and no longer needs a recent scp.
- **One release archive** holds every router binary and the installer, with SHA256SUMS.
- **Security fixes** in the page's web server block and the installer's handling of temporary
  files. See SECURITY.md for how to report a problem.
- **For contributors:** CI on Linux and macOS, CONTRIBUTING.md, a style lint in `make test`, and
  `tools/openwrt-vm.sh`, a throwaway stock OpenWrt router under qemu for testing installs.

Hardening from a review of the whole repository before the first release:

- **The side switch restores the exit node:** flipping off saves the current exit node, flipping
  on brings it back when `exit_node.host` is not set (an exit node chosen in the GL UI since is
  kept), and refuses to act when it has neither. If the save fails, the log says so before the
  exit node is cleared. The report suggests `exit_node.host` under Settings when the router has an exit node the config
  does not name.
- **HTTPS on the tailnet address:** `serve` uses tailscaled's Let's Encrypt certificate for the
  router's tailnet name when HTTPS is enabled in the tailnet; sessions signed in over HTTPS are
  never accepted over plain HTTP. A certificate near expiry or for another name is dropped and the
  address falls back to HTTP; plain HTTP to the tailnet port is redirected to the HTTPS name. The
  LAN address stays HTTP.
- **Leaks seen as they happen:** between runs the router judges every new connection from the
  kernel's connection tracking events, with the 10 second table read kept as a catch-up pass. The
  router's own connections are not judged. Events need `kmod-nf-conntrack-netlink`; without it the
  log says so and the table read is the whole feed.
- **The speed test needs a sign-in on the router:** it moves 50 to 150 MB over the uplink, so it
  is no longer open to everyone on the Wi-Fi; a router with no admin password asks you to set one.
  Running the checks stays open, and on a laptop the speed test does too.
- **Sign-in failures no longer lock everyone out:** one address is locked after five failures as
  before; other addresses on the same path (LAN or tailnet) wait 1 second after a failure, doubling
  up to 30 seconds while failures continue, instead of a five minute lockout. Failures on the LAN
  never hold sign-in over the tailnet.
- **`acl-blocked` runs without Plex:** the first `http` service on a tailnet address with a
  pinned text serves as the positive control when there is no `nas.host`. A service on the router
  never does (it answers whether or not the tunnel reaches home); a config that has only that
  loads with a note, and the check skips saying why. Each host's known-open port is dialed only
  after the same routing and proof guard as the targets.
- **`wan-identity` reads the right uplink:** the UCI interface is matched by device, or by the
  name netifd gives a PPPoE or 3G uplink (`pppoe-wan`), so a tethered phone is read from its own
  section and `wan6` is never mistaken for the uplink. A modem whose section cannot be matched
  reads "hostname unknown" instead of a guess. More GL.iNet model names are recognized.
- **Only your own gear is probed:** `acl-blocked` targets exclude devices shared into your
  tailnet, devices of users you shared with, Mullvad exit nodes and any name outside your
  tailnet's MagicDNS domain; a router running as a user's device probes that user's devices and
  tagged ones. A device whose ownership tailscaled does not report is left alone.
- **Reserved addresses cannot join the public IP quorum:** benchmark, documentation, IETF
  protocol and other reserved ranges are rejected, and an IPv4-mapped IPv6 answer is judged as the
  IPv4 address it carries. A `home_ip` in a documentation range loads with a note that it looks
  like an example.
- **Settings notes:** settings that load but cannot do what they look like (an example `home_ip`,
  a proof service on the router) are shown under the headline and logged, without stopping
  anything.
- **The uplink's gateway is masked** in the journal like the uplink name.
- **`--keep 0` keeps every run,** the default off the router; the router still keeps 96. Only the
  newest 96 full reports stay in memory and the page loads the last 500 summaries.
- **The kill switch retries:** a rule that fails to apply is retried every 5 seconds and logged,
  and one failed bridge no longer stops the others from being protected.
- **The installer notes a missing CA bundle** (a bundle file or certificates in `/etc/ssl/certs/`
  both count) and names the package for `opkg` and `apk`.
- **Page and names:** "Firewall to the WAN" (was "Open ports"), "Public IP and leaks" and "Router
  security" everywhere, verdict titles without config keys, the kill switch as a vital (under `home` only, read from
  the routing rules that `fail-closed` checks, or labeled "setting" when it could not tell), speed as
  "43 down · 36 up Mbps" with the reason for its color, health rows no longer painted red inside
  protection sections, column heads on both strips (kept on phones), the speed test's cost in
  words next to the button, and error messages that say what to do next.
- **SECURITY.md** states what the stored hash means, what plain HTTP on the LAN does and does not
  protect, and what the installer trusts.

Also in this release, from before the public preparation:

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
- **New colors.** The page, its icons and the README images use one palette: warm paper, navy ink
  and slate secondary text in light mode, deep navy with cream text in dark mode. Warnings are
  mustard on rules, ticks and fills, with a darker amber for warning text so it still meets AA.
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

Fixes from an audit of what each check proves:

- **`dns-resolver` no longer passes on the upstream network's own resolver.** On the router, the
  uplink's DNS server is asked before an allowed range can pass. When it resolves from the same
  range (a hotel resolver that forwards to Cloudflare or Quad9), the result is a warning, since
  the two paths cannot be told apart. An answer from one of AdGuard Home's own upstreams still
  passes first. With no tunnel, a pass in an allowed range now says that it names the resolver
  and not the path to it; it used to mention AdGuard Home on routers that have none.
- **The tunnel checks say when they cover IPv4 only.** `fail-closed` and `leak-watch` now warn, as
  `lan-leak` already did, on a router that has an IPv6 route to the internet: the routing rules
  they read, the connections they judge and the kill switch are all IPv4. The docs no longer say
  the kill switch means "no internet at all". The kill switch itself is unchanged.
- **"Protected" says what was measured:** the sentence under the headline and the README now say
  the router's own traffic exits at home and no LAN traffic was seen leaving outside the tunnel.
- **The service always comes back:** procd now restarts it a minute after any exit and never gives
  up (it used to stop after five quick exits), because the service is also what keeps the kill
  switch rules in step. The kill switch docs say what happens around a reboot and while the
  service is stopped.
- **`wan-exposure` reads more of the firewall config:** rules whose source is `*` (every zone),
  a forwarding from the wan zone and a default forward policy of ACCEPT now fail, where before
  only rules and port forwards naming `wan` were read. A forwarding from wan into a Tailscale
  zone that does not masquerade is noted, not failed; GL firmware 4.8 has one, and it lets
  nothing in.
- **Masking (`page.mask_ips`) closes three gaps:** the sentence under a failing headline lists the
  checks without their values, so the run history no longer carries a public address; an IPv6
  prefix such as `home_ipv6_prefix` is masked (it was shown in full); and the resolver's reverse
  name, which can spell out a home address, is dropped from the masked view.
- **Fewer writes to flash during a tunnel outage:** leaks go into the journal as one line a minute
  at most (the first at once), where every new connection used to write a line. The journal file
  is rewritten once per 200 additions; long entries used to make every addition rewrite it.
- **One recheck while the uplink is blocked:** behind a login page or with no internet, checks run
  again 30 seconds after each run, once. Each scheduled run and kick used to start a recheck
  chain of its own, so a router left offline ran thousands of times a day and its 24 hours of
  history shrank to minutes.
- **`dns-resolver` still runs with no internet:** "No internet on the uplink" is decided by two
  probes that are names, so it could not tell a dead uplink from a dead resolver, and it skipped
  the one check that shows which.
- **A network name with an apostrophe no longer breaks the Wi-Fi checks:** the reader of the
  router's config files now understands how uci writes one (`'Joe'\''s Cafe'`). Before, the whole
  file was rejected and `wifi-security` warned "unreadable" on every run.
- **`dns-adguard` finds two more plain-DNS upstreams:** one set for some names only
  (`[/example.org/]203.0.113.53`), which was skipped before the test, and an `sdns://` stamp for
  plain DNS, which was taken as encrypted because of its prefix.
- **`wan-identity` says "not the factory MAC", not "random MAC":** the check reads one bit that a
  cloned or hand-set address also has, and such an address is the same on every network.
- **Privacy page corrected:** on the router, the names of the services transmog connects to are
  looked up through the router's system resolver, which can be the upstream network's own DNS
  server. The page said every lookup went through the router's resolver.
- **Smaller binaries:** HTTP/2, which nothing used, is left out of the build (about 600 KB on
  each CPU), and so is the XML parser that read two attributes of Plex's identity (about
  130 KB). The mips and mipsle binaries were over the project's 10 MiB limit and are now under
  it, and `make release` fails, where it used to warn, if one goes over again.
- **Docs say what the DNS section covers:** the router's own DNS service and the resolver behind
  it, not the resolver each device ends up using. They also say that the leak checks watch one
  uplink, the one holding the default route.
- **`fail-closed` says when its model is incomplete:** a routing rule that selects by output
  interface, protocol, ports or user was applied as if it matched all traffic, with no sign of
  it. A pass with such a rule present is now a warning that names the rule.
- **The Wi-Fi name is read through a typed pointer:** the request stored the address of a stack
  buffer as a plain number, which the Go runtime does not update if the stack moves. No effect
  was seen; the request now holds a real pointer.
- **The installer writes less and cannot empty `/etc/hosts`:** an install with the same binary no
  longer rewrites it to flash, and the in-place edits of `/etc/hosts` and `/etc/sysupgrade.conf`
  are skipped when the temporary copy is empty (a full `/tmp` used to empty the file on uninstall).
  It also syncs to flash before it reports success: a router unplugged seconds after an install
  could come back with the binary and the init script empty.
- **The leak watcher holds less memory, and forgets ended connections:** each tracked connection
  kept its whole line of the kernel's table alive, about three times what it needs. The list of
  connections carried over from an outage is now rebuilt when the tunnel returns; it only grew
  before, and a stale entry could excuse a later connection with the same addresses and ports.
- **The link watcher asks Tailscale for less:** every 10 seconds it read the status with every
  peer and decoded it twice to use three fields; it now asks for the status without peers.
- **A change during a run is not lost:** saving settings, switching the exit node or the tunnel
  coming back while checks were running used to join that run, which may have read the old
  state, and the page then showed it until the next scheduled run. Those causes now wait for the
  run to end and start one more. The side switch no longer asks for a third run of its own.
- **Two passes now need proof that the measurement worked:** `private-relay` first resolves
  `dns.control_domain`, so a resolver that answers nothing is "inconclusive", not "blocked";
  `remote-access` warns "unverified" when the process list cannot be read, where it used to
  report no remote terminal.
- **Docs say how the page is kept off the uplink:** by listening address, with the firewall's WAN
  input policy doing the rest, not by interface.
- **`http://transmog/` comes up on GL firmware:** the web server block limited source addresses
  with `allow` and `deny`, which GL's web server is built without, so the installer's test
  rejected the block and removed it. The block now relies on its other limit: it answers only
  requests that arrived on the LAN address.
- **Probes need Tailscale's interface, not only its address range:** a route whose source is in
  100.64.0.0/10 counted as the tailnet on any interface. Carriers and phone hotspots hand out the
  same range, so with Tailscale down the one proof request could leave toward a stranger. It is
  now refused unless the interface is Tailscale's.
- **`lan-leak` counts offloaded connections as active:** with flow offloading on, a connection's
  packet counters stop while it carries traffic, so a leaking download could be read as an idle
  leftover and pass.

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
