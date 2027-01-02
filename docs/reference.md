# Reference

Commands, the status page, the installer and building. For settings see
[configuration.md](configuration.md); for what is contacted and stored, see [privacy.md](privacy.md).

## Commands

| Command | Where | What it does |
|---|---|---|
| `transmog run` | Anywhere | Check now and show the result |
| `transmog setup` | A computer, or the router | On a computer of its own: two questions that set transmog up. On the router: discover settings and write the config, confirming each value |
| `transmog config` | Anywhere | Show the settings in plain words, and where the file is. Contacts nothing |
| `transmog serve` | Router (any Linux), or a laptop behind it | Run on a schedule and serve the status page. The installed service runs this. |
| `transmog demo` | Anywhere | The status page with a made-up router; nothing is probed |
| `transmog killswitch` | GL.iNet router | Apply the kill switch setting now |
| `transmog failtest` | GL.iNet router | Stop Tailscale briefly while you browse, and report anything that leaks |
| `transmog version` | Anywhere | Print the version |
| `transmog help` | Anywhere | Explain a command, a topic or a headline |

**Three modes.** What `transmog run` checks depends on where it runs, and it works that out each
time:

1. On an OpenWrt router: the router.
2. Elsewhere, when the settings name a travel router (`router_lan_ip` or `router_mac`): that
   router's network, from the laptop behind it.
3. Otherwise: this computer on its own, with its VPN or exit node. See
   [On a computer of its own](#on-a-computer-of-its-own).

`--scope` overrides it, and `transmog run -v` on a computer says which mode was chosen and why.

**Help** is part of the program and needs no network:

| Command | Prints |
|---|---|
| `transmog help` | What transmog is, its commands and its topics, on one screen. Commands that do not work where you are (the router's, on a Mac) are left out |
| `transmog help run`, or `transmog run --help` | One command: what it does, its options, examples |
| `transmog help headlines` | Every headline of this mode, with the name scripts match |
| `transmog help checks` | What each row checks, and on a computer what a pass does not prove |
| `transmog help settings` | Every line of the settings file, with an example |
| `transmog help scripts` | Exit codes and the JSON |
| `transmog help privacy` | Everything transmog contacts, and why |
| `transmog help untunneled`, and so on | One headline, by its name: what it means, what to do, what decides it. A result that is not green ends by naming this command |

Help you asked for goes to standard output and exits 0, so it can be piped to a pager. `transmog`
with nothing after it prints the same first page on standard error, exits 2 and checks nothing. A
mistake gets two lines on standard error and exits 2: what was wrong, with a suggestion when a
command or option was mistyped (`there is no "rnu" command. Did you mean "run"?`), and where its
help is. A stray word after a command is a mistake too, so `transmog run help` no longer starts a
run. Options are written `--option` or `-option`.

### `transmog run`

| Option | Default | Purpose |
|---|---|---|
| `-v`, `--verbose` | off | Every detail line, including for passing checks. On a computer of its own, also each row's internal name and why this mode was chosen. |
| `-q`, `--quiet` | off | Print only the headline, on one line. |
| `--json` | off | Print the JSON report instead of the screen. It is saved to a file only with `--out`. |
| `--speed` | off | Also run the speed test (about 15 s, 50 to 150 MB). |
| `--out dir` | `runs/`, or `/tmp/transmog` on the router; none on a computer of its own | Where the JSON report is saved. A computer of its own saves nothing unless this is given. |
| `--config file` | the first that exists, see [configuration.md](configuration.md) | Settings file. A named file that does not load is an error. On a computer of its own so is a named file that does not exist, and any settings file that does not load: the settings say what was approved, so without them there is nothing to judge with. |
| `--expect mode` | from the settings | `home`, `direct`, `none` or `auto`. Overrides the settings, and on a laptop behind the router is the way to say what the router should be doing. |
| `--scope computer\|client\|router` | worked out | Force one of the three modes. The router is detected by `/etc/openwrt_release`. |

**Exit codes** follow the color of the headline, in every mode, so a script does not have to read
the text:

| Code | Means |
|---|---|
| `0` | Green: Protected, or no tunnel expected and nothing wrong |
| `1` | Red: not protected |
| `3` | Amber: not verified, off on purpose, or protected with warnings |
| `2` | Could not run: a wrong option, or settings that do not load |

Amber is not `0` on purpose: a result that was not proven should not read as success. Through
0.3.0 the code was `1` when any check failed and `0` otherwise, so a script that tests for `0`
now stops on amber too. `transmog run -q || echo "check the VPN"` is the shortest use of it.

**For scripts.** `--json` prints the whole report. Two of its fields are there for scripts:

- `schema` is `1`. It goes up when a field is removed, renamed or changes meaning, and never when
  one is added.
- `verdict.code` names the headline. Match it instead of `verdict.title`, whose wording may
  change. A code keeps its meaning once released.

| `verdict.code` | Headline |
|---|---|
| `protected` | Protected |
| `warnings` | Protected, with warnings |
| `no-tunnel` | No tunnel: traffic exits directly |
| `other-vpn` | Not verified: another VPN is in use |
| `direct` | Not protected: direct mode |
| `no-profile` | Not verified: traffic mode not set |
| `no-home-ip` | Not verified: home IP not set |
| `unproven` | Not verified: public IP not proven |
| `failing` | Not fully protected |
| `leak` | Leak: traffic is leaving outside the tunnel |
| `portal` | Not protected yet: captive portal |
| `offline` | No internet on the uplink |
| `tunnel-no-internet` | No internet through the tunnel |
| `off-router` | Not on the travel router |
| `route-unknown` | Not verified: cannot tell whether the default route is a tunnel |
| `no-tunnel-here` | No tunnel on this computer's default route |
| `untunneled` | Not protected: default route is not tunneled |
| `exit-unapproved` | Not protected: exit is not an address you approved |
| `ipv6-unapproved` | Not protected: IPv6 exits at an address you did not approve |
| `exit-unpinned` | Not verified: no exit address approved yet |

The last six appear only on a computer of its own. `transmog help headlines` lists the ones of the
mode you are in, and `transmog help <code>` explains one.

[Every headline](#every-headline) says what each one means.

**From a laptop.** A laptop on the router's LAN adds checks only a client can make: its gateway,
its own VPN, its DNS. Copy the router's config, then run with it:

```sh
make build
scp -O root@192.168.8.1:/etc/transmog/config.json config.local.json
./bin/transmog run --config config.local.json --expect home
```

Set `router_lan_ip` in that file if the router is not at 192.168.8.1, or the laptop reports "Not on
the travel router"; set `router_mac` to verify which router it is (see
[configuration.md](configuration.md#the-routers-address)). A laptop
cannot see the router's exit node setting, so pass `--expect`.

### On a computer of its own

A Mac or a Linux computer with no travel router in its settings is judged on its own: does its
traffic really leave through your VPN or exit node? Built from a checkout (`make build`); the
Homebrew package comes with 0.4.0. On Windows it builds but has not been run: the route reads as
"Not verified" there until transmog can classify Windows interfaces.

**The first run.** `transmog run` with no settings file, at a terminal, first says what transmog
is and offers setup, before anything is sent over the network. "Not now" is remembered as a
settings file with nothing approved in it, so the question is asked once. Closing the input
without an answer (Ctrl-D) checks nothing and saves nothing, and the question comes back next
time. A script, a pipe, `--json` and `-q` never get a question.

**Settings that do not load stop the run** (exit code 2, with each problem named). The settings
say which mode this is and what you approved; judged without them, a computer whose file says "a
tunnel must be up" would read "no tunnel expected". The router, and a run with `--scope client`,
go on with the defaults as before.

**`transmog setup`** looks at the connection and asks two questions: whether to approve the
address your traffic comes out at, and whether the DNS resolver that answers is the one you
expect. You do not have to know either address. Turn your VPN or exit node on first, and setup
shows what it sees; what you need to know is only whether the VPN that is on is the one you use.
The resolver is shown as the internet sees it, at its public address: a Pi-hole or router that
does the lookups itself shows up at the public address of its network, and one that passes them
on to a DNS service shows up at that service's address. Setup says so when the address shows it:
the same address as your exit, this computer's own address (it does its own lookups), or an
address inside this network. A resolver that uses IPv4 and IPv6 is shown, and approved, at an
address of each. A resolver in your own network or at your exit is approved at that address alone
(for IPv6, its network): when it changes, `transmog run` shows the new address beside the approved
one, and setup asks whether to approve it too or in its place. A DNS service elsewhere is approved
as a range, because it answers from many addresses. A computer with no VPN of its own skips the
first question and can still approve its resolver. At each question `?` explains how to
decide and `s` skips. Each answer is a typed letter; Enter
alone approves nothing. It then writes the settings file
(`~/.config/transmog/config.json`, readable by you only) and checks again. Run it again when your
VPN or its address changes: it shows what is approved, adds to it or replaces it, and keeps a copy
of the settings as they were beside the new ones as `config.json.bak`. A settings file that is a
link stays a link, and one it cannot read or load is left alone. While your traffic is not going
into a tunnel it offers no exit address to approve, because that address would be your own connection;
you can turn the VPN on and have it look again, or type the VPN's address yourself. It always
needs a person at a terminal.

**`transmog config`** shows what is approved and where the file is.

**Help** is `transmog help`, then `transmog help run` for a command, a topic or a headline. The
other way round works too: `transmog run help` and `transmog run --help` show the same page.

**Color.** On a terminal, questions and headings are bold, what you can type has a color of its
own, and the marks are green, amber and red. In a pipe or a file, with `NO_COLOR` set or with
`TERM=dumb`, there is none. No word, mark or space depends on it.

**The result** opens with the headline, then a sentence, then one row per check, named as the
status page names them, and ends with what to do when something needs doing. It fits one screen
of 80 columns. "Protected" is claimed only when the default route leads into a tunnel, two services
agree on an exit address you approved, over TCP and over UDP, and IPv6 has no route or comes out at
an approved address too. Every green result says what it does not cover: apps set to bypass the
VPN, and what happens if the tunnel drops. [checks.md](checks.md#on-a-computer-of-its-own) says
what each row proves.

**Not there yet:** `transmog serve` and the status page (0.5.0), reading Tailscale's own state on
the Mac (0.4.1), and a menu bar icon.

### `transmog serve`

On a computer of its own `serve` does not start yet and says so; the page for computers comes with
0.5.0. Behind a travel router, name the router in the settings or pass `--scope client`.

| Flag | Default | Purpose |
|---|---|---|
| `--config file` | as for `run` | Config file. One that does not load never stops the service; see [configuration.md](configuration.md#when-the-config-has-a-problem). |
| `--expect mode` | auto | `home`, `direct`, `none` or `auto`. Overrides the config and Tailscale. |
| `--scope client\|router` | detected | As for `run`. |
| `--listen addr:port` | the router's LAN and tailnet addresses on the router, `127.0.0.1:8088` elsewhere | Where to serve the page. Repeatable; when given, it replaces the defaults. |
| `--interval d` | `15m` | Time between scheduled runs, at least `1m`. Raise it if data is metered. |
| `--keep n` | `96` on the router, `0` elsewhere | Runs kept in history (96 is a day at 15 minutes). `0` keeps every run: on a laptop, `runs/` is your own record and nothing in it is deleted. Only the newest 96 stay in memory (older ones are read from disk when opened), and the page loads the newest 500. |
| `--out dir` | `runs/`, or `/tmp/transmog` on the router | Where reports are kept. |
| `--journal file` | `/etc/transmog/journal.log` on the router, memory elsewhere | The Recent changes journal. |

`--listen` takes only specific loopback, private or tailnet addresses; a wildcard such as `0.0.0.0`
or a public address is refused. Each address is checked against the interface that holds it, before
binding and every 30 seconds after. A 100.64.0.0/10 address is served only from a Tailscale
interface, since hotels and phone hotspots hand out addresses from that range too. On Linux and the
router that means `tailscale0`, never another VPN's interface; on macOS, where the Tailscale app and
other VPNs all get a `utunN` interface, any `utun` counts. On the router an address on an uplink is
never served. If an address moves onto an uplink, the page stops serving it.
An address not up yet (the LAN at boot, Tailscale still connecting) is retried every 30 seconds.

### `transmog demo`

| Flag | Default | Purpose |
|---|---|---|
| `--listen addr:port` | `127.0.0.1:8088` | Where to serve the demo page. |
| `--scenario name` | `home` | `home`: a tunnel home, everything configured. `direct`: the same router with the side switch toward the dot for the last two hours. `unconfigured`: fresh out of the box, no config and no Tailscale. |

It serves the real page and API with a day of made-up history. Runs and speed tests are simulated.
`kill -USR1 <pid>` flips the simulated side switch.

### `transmog setup`

On a computer of its own, see [above](#on-a-computer-of-its-own). On the router it discovers the LAN address and MAC, and with Tailscale up the exit node, your
home IP (while the exit node is on) and a Plex server (by asking online tailnet devices for Plex's
identity), then asks you to confirm each one. An existing config is the starting point, and
anything setup does not manage is kept. The result must load before it replaces the file.

| Flag | Default | Purpose |
|---|---|---|
| `--config file` | `/etc/transmog/config.json` on the router, elsewhere the file `run` reads | The file to create or update. |
| `--yes` | off | On the router: ask nothing, and accept every discovered value. Refused on a computer, where setup asks before it approves anything. |

`sh install.sh --setup` runs it for you after installing.

### `transmog config`

Prints where the settings file is and what it says, in the words of the result screen: on a
computer of its own the approved exit addresses and resolvers, on the router the home IP, the exit
node and the home server. It contacts nothing. Settings that do not load are listed with what is
wrong, and the exit code is 2. Option: `--config file`.

### `transmog killswitch` and `transmog failtest`

`killswitch` makes the router's kill switch rules match `kill_switch` and GL's exit node setting.
The service does this on its own (at start, and whenever the setting changes, trying again every 5
seconds after a failure), and so does the side switch, so you rarely need it by hand. Flag: `--config file`.

`failtest` proves what happens when the tunnel drops, with real traffic. It stops Tailscale the way
GL does on every uplink reconnect, watches the routing and the connection table every second while
you browse on a device, then starts Tailscale again. It needs an exit node set and in use. For the
length of the test, devices have either no internet (the kill switch held) or unprotected internet
(it did not), which is why it asks first and never runs on a schedule. Like the kill switch, it
looks at IPv4 only.

| Flag | Default | Purpose |
|---|---|---|
| `--seconds n` | `20` | How long Tailscale stays down, 5 to 120. |
| `--yes` | off | Do not ask for confirmation. |
| `--config file` | `/etc/transmog/config.json` | Config file. |

### On the router

| Command | What it does |
|---|---|
| `/etc/init.d/transmog kick` | Ask the running service for a run now |
| `/etc/init.d/transmog restart` | Restart the service (also `start`, `stop`, `enable`, `disable`) |
| `logread -e transmog` | The service log since boot |
| `cat /etc/transmog/journal.log` | Recent changes, kept across reboots |
| `transmog run -v` | A run in the terminal, with every detail |

## The status page

- **Where:** port 8088 on the router's LAN address and its own tailnet address, never on the network
  it joins. On GL.iNet routers it is also **http://transmog/**: the installer adds the names
  `transmog` and `transmog.lan` to `/etc/hosts` (dnsmasq and AdGuard Home answer from it) and a block
  to GL's web server that forwards only those names to port 8088, leaving the GL admin page as it
  was. A browser may treat a bare `transmog` as a search; type `transmog/`. On other routers,
  http://transmog:8088/ works when the router's DNS reads `/etc/hosts`.
- **HTTPS over the tailnet:** when the tailnet issues HTTPS certificates (Tailscale admin console,
  DNS, **Enable HTTPS**), the router asks its own tailscaled for the certificate of its MagicDNS
  name and serves `https://<router>.<tailnet>.ts.net:8088/` on the tailnet address, re-reading the
  certificate daily in the background. Over the tailnet, the bare IP (`http://100.x.y.z:8088/`)
  and the short name (`http://<router>:8088/`) redirect to that full HTTPS name, keeping the path.
  Without a certificate, or once the one held is within 6 hours of expiry or no longer matches the
  router's name, that address serves plain HTTP (Tailscale encrypts it on the wire either way) and
  moves back to HTTPS by itself when a new one arrives. The LAN address is always plain HTTP: no
  name a browser trusts points at it.
- **When it runs:** at start, every 15 minutes, when the uplink or the tunnel changes, when the exit
  node setting changes, after a settings save, 30 seconds after any run that found a login page in
  the way or no internet on the uplink, and when you press **Run checks**. Runs never overlap.
- **Run checks** can be pressed again 30 seconds after the last run ends; sooner, the page shows how
  long to wait (the API answers `429 Too Many Requests`). **Speed test** has a 2 minute cooldown
  and, on the router, needs the admin signed in (Settings): it moves 50 to 150 MB through the
  uplink, which is not something any device on the LAN should be able to start. A router with no
  admin password has no one to sign in, so there the button answers "Set a router admin password
  to enable the speed test". On a laptop and in the demo it stays open.
- **What the headline claims:** only what a finished run proved for the router's current setting.
  On GL.iNet the page reads the exit node setting and the side switch every 2 seconds, so a flip
  toward the dot reads "Not protected: direct mode" at once, and a flip back reads "Checking
  protection…" until a run proves it.
- **Storage:** reports in RAM, the journal on flash. [privacy.md](privacy.md#what-is-stored-on-the-device)
  lists every file.

### Every headline

| The headline says | It means | Do this |
|---|---|---|
| **Protected** | A finished run proved the router's own traffic exits at your home IP (with a WireGuard tunnel: traffic sent into the tunnel), no traffic from your devices was seen leaving outside the tunnel, and no protection check had a problem | Nothing. |
| **Protected, with warnings** | The router's traffic exits at home, but a protection check warned | Open the checks named under the headline. |
| **No tunnel: traffic exits directly** | No tunnel is set up. The upstream network and its provider can see where traffic goes | Nothing, if that is your plan. Fix what the security line lists. To change it, see [Send traffic home](../README.md#send-traffic-home-optional). |
| **Not verified: another VPN is in use** | The router sends LAN traffic into a VPN transmog does not check, such as an OpenVPN client. Where that traffic exits, and whether any of it leaks, was not looked at | Nothing, if that is your plan: the router's security settings are still checked. A Tailscale exit node and a WireGuard full tunnel are what gets verified. |
| **Not protected: direct mode** | A tunnel is set up but it is off: the exit node (on GL.iNet, the side switch is toward the dot), or the WireGuard client | Move the switch away from the dot, choose an exit node, or turn the WireGuard client on. |
| **Checking protection…** | The router was just set to send traffic home | Wait. It says Protected only once a run proves it. |
| **Checking…** or **Problem found, still checking…** | A run is in progress | Wait. The last result is shown below the headline. |
| **Not verified: …** | transmog cannot prove the claim yet: no expected traffic mode, no home IP, or the IP echo services disagreed | Follow the sentence under the headline. It names the setting. |
| **Not fully protected** | A protection check failed | Click the check named under the headline. |
| **Leak: traffic is leaving outside the tunnel** | Devices' traffic left through the upstream network instead of the tunnel | Check the tunnel. Read about the [kill switch](configuration.md#kill-switch). |
| **Not protected yet: captive portal** | The network wants you to log in | Open any `http://` page on a device to get the login screen. With a tunnel, turn the exit node off first (side switch toward the dot), then back on. |
| **No internet on the uplink** | Nothing answers through the network the router joined | Check that network. With a tunnel, turning the exit node off tells a tunnel problem from a network problem. |
| **No internet through the tunnel** | (stock OpenWrt with a WireGuard tunnel) Nothing answers through the tunnel, which there carries the router's own traffic too, so the upstream network cannot be tested apart from it | Look at `wireguard` for the tunnel's last handshake. To log in to the upstream network, turn the WireGuard client off, log in, and turn it back on. |
| **Not on the travel router** | (laptop) This laptop's gateway is a different router | Join the travel router's Wi-Fi. If the router is not at 192.168.8.1, set `router_lan_ip` in the laptop's config. |

Health problems, such as a home server that is asleep or slow DNS, never change the headline. They
are listed in their own block, so the headline stays about protection.

### How the page stays safe

The page has no login for reading, so the server guards every request:

- **Host allowlist.** Only the addresses it serves (and, on the router, `transmog`, `transmog.lan`
  and its MagicDNS name) are accepted in the `Host` header. This defeats DNS rebinding, where a
  hostile web page points its own name at the router and reads the answers.
- **Changes need a custom header and a matching Origin.** Every POST must carry `X-Transmog: 1` and,
  when the browser sends `Origin`, the page's own origin. This defeats cross-site request forgery
  from another tab. No CORS preflight is ever granted.
- **A strict Content Security Policy.** The page loads scripts, styles and data only from itself,
  cannot be framed, and sends no referrer.
- **The browser's address** forwarded by the router's web server (`X-Real-IP`, for http://transmog/)
  is believed only on connections from the router itself.

Sign-in and its limits over plain HTTP are covered in [configuration.md](configuration.md#the-settings-page)
and [SECURITY.md](../SECURITY.md). After a failed sign-in, attempts wait 1 second, doubling with
each further recent failure up to 30 seconds; the LAN and the tailnet are held separately, so
someone on the Wi-Fi cannot keep you from signing in over the tailnet.

### Cost

The binary is about 8.4 MB on arm64 (from 8.4 to 10.1 MB across the five router CPUs). Measured on
a GL-MT3000, a run takes about 0.25 s of CPU and 50 KB of traffic (about 5 MB a day at 15 minute
intervals), and the service uses about 15 MB of RAM. A speed test adds 50 to 150 MB.

## install.sh

Run from an unpacked release (`sh transmog/install.sh`) or from the repository (`make deploy`).
POSIX sh; works from macOS and Linux.

```sh
sh install.sh [options] [target]
```

| Option | Meaning |
|---|---|
| `target` | The ssh destination: `user@host`, an alias from `~/.ssh/config`, or `ssh://root@host:port`. Default `root@192.168.8.1`. |
| `--setup` | After installing, run `transmog setup` on the router to confirm discovered values interactively. |
| `--uninstall` | Remove transmog. Keeps `/etc/transmog` (config and journal). |
| `-h`, `--help` | Show the help. |
| `CONFIG=file` | Copy this file to `/etc/transmog/config.json`, **replacing** the router's config. The old one is kept as `config.json.bak`. Without it, an existing config is never touched. |
| `BIN=file` | Install this binary instead of picking one. |
| `SSH_OPTS=...` | Extra ssh options, such as `-F path/to/ssh_config`. |

- **One password prompt.** One ssh connection is opened and shared, so a router with a password asks
  for it once.
- **One archive for every router.** The release holds a binary for each CPU in `bin/`; the installer
  reads the router's CPU (`uname -m` and the ELF header of `/bin/busybox`) and copies only the one it
  needs: arm64, armv7, mipsle, mips or amd64.
- **What it installs:** `/usr/bin/transmog`, `/etc/transmog/`, the procd service
  `/etc/init.d/transmog`, and an uplink hotplug script that asks for a run when the uplink changes.
  All are listed in `/etc/sysupgrade.conf`, so a firmware upgrade keeps them.
- **GL.iNet extras, skipped elsewhere:** the side switch script (`/etc/gl-switch.d/transmog.sh`, when
  the model has a switch and it is not already given another function) and the web server block
  for http://transmog/ (only after `nginx -t` accepts it; otherwise it is removed again). The switch
  script turns on `exit_node.host`. When that is not set, it keeps an exit node chosen in the GL UI
  since, or else turns on the one it last turned off (saved in `/etc/transmog/switch.last`). If it
  cannot save that file and `exit_node.host` is not set, it still turns the exit node off (going
  direct is what was asked for) and warns in the system log that "on" cannot bring it back.
- **Config:** a first install copies `config.local.json` when there is one next to the script.
  Otherwise there is none, and transmog runs with defaults.
- After installing, it restarts the service, waits for the page to listen, and prints its address.
- **CA certificates:** the public IP observers and the firmware check use HTTPS. transmog reads
  `/etc/ssl/certs/ca-certificates.crt` or the per-certificate files OpenWrt's `ca-certificates`
  package puts in `/etc/ssl/certs/`. GL firmware ships them; on a plain OpenWrt build with neither,
  the installer says so and those checks warn until `opkg install ca-bundle` (`apk add ca-bundle`
  on OpenWrt 25 and later).

## Makefile

Works with GNU make 3.81 (macOS's own).

| Target | What it does |
|---|---|
| `make build` | `bin/transmog` for this machine |
| `make build-router` | `dist/transmog-linux-<arch>` for every router CPU. One CPU: `ARCHS=arm64` |
| `make size` | The size of each router binary that is in `dist/` now, and a failure when one is over 10 MiB. It builds nothing: run `make build-router` first |
| `make check-go` | Fail unless the compiler in use is the one `go.mod` names |
| `make build-computer` | Compile for macOS and Windows, both CPUs, to prove they still build. Nothing is kept |
| `make deploy ROUTER=root@<router>` | Build the router binaries and install with `install.sh`. Also takes `ARCHS=` and `INSTALL_FLAGS=--setup` |
| `make uninstall ROUTER=root@<router>` | Remove it from the router (keeps `/etc/transmog`) |
| `make release` | Run the tests, then build `dist/release/transmog.tar.gz` (every router binary, the installer, docs and example config) and `SHA256SUMS` |
| `make demo` | Build and run the demo on http://127.0.0.1:8088/ |
| `make demo-gif` | Re-record the README animation in light and dark (needs Chrome, Node 22+ and ffmpeg) |
| `make test` | `go vet` (this machine, linux/arm64 and windows/amd64), the style lint, gofmt, and `go test -race`, with the build's tag |
| `make lint` | The style lint alone: no em dashes or emoji anywhere, no en dashes in prose |
| `make shellcheck` | shellcheck on the shell scripts (skipped, with a note, when it is not installed) |
| `make clean` | Remove `bin/` and `dist/` |

`ROUTER` defaults to `root@192.168.8.1`. The old names `deploy-beryl`, `uninstall-beryl` and
`build-beryl` (and `BERYL=`) still work.

## Building

Needs Go and make. `go.mod` names the compiler in its `toolchain` line, and every make target
builds with exactly that one, so that a build on your machine and a build in CI are the same
build. A Go that is older or newer fetches it the first time; `GOTOOLCHAIN=local make ...` uses
the installed Go instead. `make check-go` fails when the compiler in use is not the one `go.mod`
names, and `make release` and CI both run it.

Every build is `CGO_ENABLED=0`, trimmed and stripped, with the version from `git describe`. Dependencies are the standard library plus `golang.org/x/net`
and `golang.org/x/sys`. The binary never runs other programs. It is built with the
`nethttpomithttp2` tag, which leaves HTTP/2 out of Go's `net/http`: the page and every probe speak
HTTP/1.1, and the tag saves about 600 KB. `make test` uses the same tag.

Measured sizes for this release (1 MB is 1,000,000 bytes). `make size` fails if a router binary
is over 10 MiB (10.5 MB), because router flash is small. `make release` and every CI run call it:

| CPU | Size |
|---|---|
| arm64 | 8.5 MB |
| armv7 | 9.0 MB |
| amd64 | 9.2 MB |
| mips, mipsle | 10.2 MB |

## Plain Linux

transmog also runs on an ordinary Linux machine (amd64 or arm64), for example a small server on the
travel LAN:

```sh
transmog serve --listen 192.168.8.20:8088
```

There is no init script for it: run it from your own service manager. Without `/etc/openwrt_release`
it behaves as a client on the LAN, so it runs the laptop checks, keeps the journal in memory and
reports in `runs/` (use `--journal` and `--out` to keep them elsewhere), and Settings is view-only.

## Testing on a stock OpenWrt router

`tools/openwrt-vm.sh` boots a throwaway OpenWrt x86_64 router under qemu, with its LAN reachable on
127.0.0.1 only, for testing `install.sh` and the page without hardware:

```sh
tools/openwrt-vm.sh start                  # first start downloads and verifies the image
make build-router ARCHS=amd64
tools/openwrt-vm.sh install                # deploy/install.sh against the VM
tools/openwrt-vm.sh page                   # fetch the status page
tools/openwrt-vm.sh reset                  # back to factory state
```

`tools/openwrt-vm.sh --help` describes the network layout and the other commands.
[CONTRIBUTING.md](../CONTRIBUTING.md) has the rest of the contributor workflow.
