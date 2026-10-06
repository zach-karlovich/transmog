# Review findings and fixes, October 2026

In October 2026 the whole repository was read with a critical eye: what the checks prove, what the
page says, what the router exposes to the network it is plugged into, and what the code does when
something goes wrong. This document lists what was found and what changed, one finding at a time,
for anyone who runs transmog or wants to judge whether to. It is written for a stranger: each
finding says what was wrong, why it matters when the router sits on a hotel network, and what
changed, with the file names for those who want to read the code.

Addresses in this document are documentation values (203.0.113.x, 100.64.0.x and so on), never
anyone's real ones.

The rule for every change was: fix what the review found, add the two things that make the tool
better at its one job, and nothing else. No new checks, no new Go dependencies, no release
infrastructure. The last section lists what was deliberately left alone.

## The side switch could clear an exit node it could not restore

**What was wrong.** On a GL.iNet router the installer wires the side switch: toward the dot turns
the exit node off, back turns it on. Turning it on needed `exit_node.host` in the config. Without
that key, a flip off cleared the exit node and a flip back did nothing, so the router sat in direct
mode with the switch saying home.

**Why it matters.** The switch is the one control you reach for in a hurry. If it only works one
way, a traveler who flipped it off at check-in and back on at the desk is browsing the hotel network
directly without knowing.

**What changed.** Flipping off first saves the current exit node to `/etc/transmog/switch.last`
(mode 0600) and only then clears it. Flipping on uses `exit_node.host` when it is set, else the
saved value, and refuses to change anything when it has neither, saying so in the log. Uninstall
removes the file. The report also suggests `exit_node.host` under Settings when the router has an
exit node set and the config does not, so the switch has a pin to come back to.
Files: `deploy/transmog.switch`, `deploy/install.sh`, `internal/agent/profile.go`.

## Anyone on the Wi-Fi could spend your data

**What was wrong.** The status page is open to everyone on the router's LAN, and so was its "Speed
test" button, which moves 50 to 150 MB over the uplink.

**Why it matters.** On a tethered phone or a metered hotel plan, anyone on the Wi-Fi (or a guest
you handed the password to) could run the test in a loop.

**What changed.** Running the checks stays open to the LAN. On the router the speed test now needs
a signed-in admin (a router with no admin password answers "Set a router admin password to enable
the speed test"; a laptop stays open); the page asks you to sign in when you press the button without a session, and the button
shows its cost in words next to it instead of in a tooltip (phones have no tooltips).
Files: `internal/serve/http.go`, `internal/web/app.js`, `internal/web/index.html`.

## One bad neighbor could lock everyone out of Settings

**What was wrong.** After enough failed sign-ins from any address, the server stopped accepting
sign-ins from every address for five minutes. One device on the LAN could keep you out of your own
Settings page by failing on purpose.

**Why it matters.** Settings is where you change the mode, pin the exit node and turn the kill
switch on. A denial of that page at the moment you need it is a real cost, and the attacker needs
only to be on the same Wi-Fi.

**What changed.** The per-address lockout stays (five failures in five minutes locks that address
for five minutes). The global lockout is now a hold per path (LAN or tailnet): 1 second after a
failure, doubling with each further failure in five minutes up to 30 seconds, which keeps guessing
slow without shutting you out, and a LAN neighbor can never hold sign-in over the tailnet. The page retries on its own when it meets the
hold. The router's password hash, read from `/etc/shadow` for each challenge, is also cached for
30 seconds (and re-read when the file changes), so a flood of challenge requests does not become a
flood of reads from a root-only file on flash.
Files: `internal/serve/auth.go`, `internal/serve/config.go`, `internal/web/settings.js`.

## The hotel's gateway address reached the journal unmasked

**What was wrong.** With `page.mask_ips` on, the stored runs mask the upstream network's addresses.
The journal line written when the uplink changed ("uplink Wi-Fi CoffeeShop via 10.20.0.1") did
not mask the gateway.

**Why it matters.** The journal is visible to anyone on the LAN, and over time it becomes a list of
the networks the router has joined.

**What changed.** The gateway is masked with the same rule as the uplink name before the line is
written. Masking happens at write time on the router, so even the signed-in admin cannot recover
the unmasked value later; the privacy document now says so.
Files: `cmd/transmog/watch.go`, `docs/privacy.md`.

## A reserved address could join the public IP quorum

**What was wrong.** The public IP is decided by asking several independent services and requiring
two to agree. The filter for a usable answer rejected private and carrier-grade NAT ranges but not
the other reserved ranges, so a benchmark address (198.18.0.0/15) or a documentation address
(192.0.2.0/24) returned by a broken or hostile service could count.

**What changed.** `IsPublic` also rejects 0.0.0.0/8, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24,
198.18.0.0/15, 240.0.0.0/4, the IPv6 discard prefix 100::/64 and the IPv6 documentation block
3fff::/20, and judges an IPv4-mapped address as the IPv4 address it carries, with a table test. Two documentation ranges,
198.51.100.0/24 and 203.0.113.0/24, are deliberately still treated as public because this project
uses them as its stand-in public addresses in tests, docs and the demo (see the project rules). On a
real network those ranges never appear in a real answer, so the choice costs nothing in practice,
but it is a deviation from the review's first suggestion and is recorded here as one. A `home_ip`
in one of them loads with a note that it looks like an example address.
Files: `internal/config/config.go`, `internal/config/config_test.go`.

## The router probed every device on your tailnet

**What was wrong.** The `acl-blocked` check proves the router's tailnet identity cannot reach the
SSH port of other devices. It picked its targets from every online peer, including devices shared
into your tailnet from someone else's.

**Why it matters.** The project rule is to probe only your own gear. A device shared in by a friend
is theirs, not yours, even when the probe is harmless.

**What changed.** Targets are chosen by a new rule, `Ours`. A device is never a target when
tailscaled marks it a sharee node (owned by someone you shared with), when another user shared it
in (`AltSharerUserID`), when it has a location (a Mullvad exit node), or when its MagicDNS name is
outside the router's own tailnet domain. Of the rest: when the router runs as a user's device, that
user's other devices plus the tailnet's tagged devices; when the router has its own tagged
identity, every device in the tailnet. Missing data means not a target. The privacy
document states the rule. The plan first proposed "peers sharing a tag with the router", which
would have left an untagged home server out; ownership is the better line.
Files: `internal/platform/tailscale.go`, `internal/agent/wire.go`, `docs/privacy.md`.

## The tailnet ACL check only ran for Plex users

**What was wrong.** `acl-blocked` needs a positive control: one tailnet service the router is
allowed to reach, to prove the probe works before it reports that other ports are blocked. The only
control it knew was the Plex port from `nas.host`. Without Plex the check skipped.

**Why it matters.** The check is what tells you the router's identity is fenced in. Most people
without a Plex server still have something at home worth proving reachable, and the config already
lets them name it.

**What changed.** The first `http` service on a tailnet address with a pinned text (`contains`)
now serves as the control when there is no NAS (never one on the router, which answers whether or
not the tunnel reaches home), the same service that already anchors the "reaches home" proof. The
skip message names what it needs: `nas.host` or an `http` service with `contains`.
Files: `internal/checks/acl.go`, `internal/agent/wire.go`, `docs/checks.md`.

## The hostname check guessed the wrong uplink

**What was wrong.** `wan-identity` reports what the router tells the hotel's DHCP server about
itself. It picked the UCI interface section by a prefix guess (`eth` means `wan`, anything else
means `wwan`), so a tethered phone or a USB modem was read from the wrong section. Its list of
model names (which it uses to warn when the hostname gives the router away) knew a handful of
models.

**What changed.** The section is found by matching its `device` or `ifname` option against the
live uplink interface, then by the name netifd gives a point-to-point uplink (`pppoe-wan` is the
`wan` section), then by a guess (`wan`, `tethering`, `wwan`) only for wired, USB and Wi-Fi names.
DHCPv6 sections (`wan6`) never count. A modem, or any uplink no section is bound to, reads
"hostname unknown" with the reason, instead of a claim about a section it did not read. The model list covers the current GL.iNet range and plain "openwrt".
Files: `internal/checks/wanidentity.go`, `internal/checks/wanexposure_test.go`.

## Names that said less than the check does

**What was wrong.** The firewall check was labeled "Open ports", which suggests a port scan; it
reads the router's firewall configuration. The egress section was "Where traffic exits" on the page
but "Public IP" in the vitals, and "Router settings" in one place was "Router security" in another.
Verdict titles carried config keys ("Not verified: home_ip not set").

**What changed.** "Firewall to the WAN", with the About sentence saying it reads the config, not
the live rules, so a rule added by hand is not seen. Sections are "Public IP and leaks" and "Router
security" everywhere: page, CLI, docs. Verdict titles are plain ("Not verified: home IP not set")
and the sentence under them keeps the key for anyone who wants to go and set it.
Files: `internal/checks/about.go`, `internal/checks/sections.go`, `internal/checks/verdict.go`,
`docs/checks.md`, `README.md`.

## Small things that were wrong

- **`--keep` could not mean "keep everything".** A laptop running `serve` for a long trip lost old
  runs after 96. `--keep 0` now keeps every run and is the default off the router; the router keeps
  its default of 96 (flash is small). Files: `internal/serve/store.go`, `cmd/transmog/serve.go`.
- **A router without a CA bundle failed every HTTPS probe with a confusing error.** The installer
  now checks for the bundle and names the package to install when it is missing. File:
  `deploy/install.sh`.
- **The upload speed test counted a chunk the server had rejected.** It stops counting on a failed
  body copy or a non-200 answer. File: `internal/checks/speed.go`.
- **A dead field.** Settings read a `weak_hash` flag the server no longer sends; the detection of an
  md5-crypt router password (the `$1$` salt) stays. File: `internal/web/settings.js`.
- **SECURITY.md said less than it should.** It now states that the stored password hash is the
  secret in challenge-response (someone with the hash can sign in without the password), that an
  active attacker on the LAN can hijack a plain-HTTP session and that `wifi-security` is the check
  guarding that attacker class, and that the installer's trust anchor is HTTPS to GitHub, with
  `SHA256SUMS` detecting damage, not hostility.

## Tests where the risky logic lives

Two pieces of code decide what the router does when state changes: the profile resolver (which of
home, direct or none the run expects, from the GL setting, tailscaled's state and the config) and
the kill switch planner (which blackhole rules to add and remove when the exit node turns on or off).
Both had tests for a few cases.

**What changed.** The resolver has a table test over the full matrix (every base, place, GL intent,
seven tailscaled states, tunnel configured or not, several hundred combinations) with rule-based
assertions, so a change that quietly turns a direct run into "none" fails the build. The kill
switch keeps its existing order, adding rules before removing any; applying a plan is now a pure
function, with a test for that order and for a failure part way through.
Files: `internal/agent/profile_test.go`, `cmd/transmog/killswitch.go`, `cmd/transmog/main_test.go`.

## Addition: HTTPS on the tailnet address

**What was missing.** The status page was plain HTTP on both of its addresses. On the LAN that is
a known limit (see below). Over the tailnet it was simply unfinished: Tailscale can issue a real
Let's Encrypt certificate for the router's own name, and nothing used it.

**What changed.** On the router, `serve` asks tailscaled for the certificate of its tailnet name
through the same local socket it already reads status from, and serves HTTPS on the Tailscale
address when it gets one. No new dependency: the TLS stack is Go's standard library and the
certificate is tailscaled's. The certificate is re-read daily; when HTTPS is not enabled in your
tailnet (Tailscale admin console, DNS, Enable HTTPS) the listener stays on HTTP and the log says so
once. A listener that started plain moves to HTTPS by itself when the certificate appears. Sessions
issued over HTTPS carry the `Secure` cookie flag and are never accepted over plain HTTP; the
same-origin guard knows which scheme it is on. The page is then
`https://<router>.<tailnet>.ts.net:8088/`. The LAN address and `http://transmog/` stay plain HTTP.
Files: `internal/platform/tailscale.go`, `internal/serve/tls.go`, `internal/serve/listen.go`,
`internal/serve/auth.go`, `docs/reference.md`, `SECURITY.md`, `docs/privacy.md` (Let's Encrypt
publishes the name in certificate transparency logs; only when you enable HTTPS).

## Addition: leaks seen as they happen

**What was missing.** Between runs, `leak-watch` read the router's connection table every 10
seconds and compared snapshots. A connection that opened and closed inside those 10 seconds, the
usual shape of a DNS query or a short HTTPS request, could leave outside the tunnel unseen.

**What changed.** On Linux the watcher also subscribes to the kernel's connection tracking events
(netlink, the same source `conntrack -E` uses) and judges every new connection as it is created,
with the same rule the snapshots use. The 10 second read stays as a catch-up pass, so a burst that
overflows the event socket is still seen; a laptop, which has no such socket, keeps the 10 second
read only. The check's value now reads "0 leaks in 412 new connections and 89 samples".
Files: `internal/platform/ctevents.go`, `internal/platform/ctevents_linux.go`,
`internal/platform/ctevents_other.go`, `cmd/transmog/watch.go`, `internal/checks/leakwatch.go`.

## The page: say one thing, once, with a label

The design stays: ink on paper, text-weight buttons, history strips aligned in time, and the few
playful lines. These changes make the page keep its own rule that color appears only where
something needs attention and that every number carries a label.

- **Health rows inside protection sections.** A health check that failed (your home automation not
  answering) painted its row red inside "Home over Tailscale" and again in the Health block, and
  the section's own mark went red although nothing about protection had changed. The row now stays
  ink with a small "health" tag, the section keeps its mark and its summary says "(health)", and
  the red row appears once, in Health. Files: `internal/web/app.js`, `internal/web/app.css`.
- **The kill switch is a vital.** It was buried in a section value that truncated at "in tunnel
  (kill swi…". Under `home`, the vitals row now shows "Kill switch: off, leaks if the tunnel drops"
  (or "on"), read from what `fail-closed` found in the routing rules, not copied from the setting:
  a kill switch that is set on with its rules missing shows "off" in red. When `fail-closed` could
  not tell, the vital shows the setting and says so. The fail-closed value is just "in tunnel"; the
  explanation stays in its detail. Files:
  `internal/checks/output.go`, `internal/agent/agent.go`, `internal/checks/failclosed.go`.
- **Numbers with labels.** The speed vital reads "43 down · 36 up Mbps, below 4K" instead of
  "43 / 36 Mbps" in an unexplained color. Section counts carry "6 of 7 passed" for a pointer or a
  screen reader. Both strip tables have column heads (the speed strips had none), and on a phone the
  heads fold to one line instead of disappearing.
- **Messages that say what to do.** "Houston, we've had a problem" stays as the opener and gains the
  next step: is the router on, is this device on its Wi-Fi, and that the page reconnects on its own.
  The sign-in bar says why changes need the router password before its Calvinball line.

## Known limits, left alone on purpose

These came up in the review and were not changed, each for a reason.

- **Release signing.** The installer trusts HTTPS to GitHub; `SHA256SUMS` detects a damaged
  download, not a hostile one. Signing releases would add a key to manage and a tool to install on
  every router. For a tool this size the HTTPS anchor is the honest answer, and SECURITY.md says so.
- **HTTPS on the LAN address.** A self-signed certificate means a warning page on every device, and
  the attacker it would guard against (someone on your router's Wi-Fi) is the one `wifi-security`
  already checks for. Sign in over the tailnet address when you are on a network you do not trust.
- **Splitting `app.js` and `settings.js`.** They are long single files on purpose: no build step,
  no bundler, nothing to install. Settings already loads only when opened.
- **Pushing run history home.** Useful, and listed under "Not built yet" in the project notes. It
  needs a receiving end and a story for what leaves the router; not part of this round.
- **Decorative elements.** The chronograph, the tachymeter scale under the speed bar, the moon-day
  footnote and the playful lines stay. They do not compete with the data and the owner likes them.
- **fw4 (nftables) routers.** Nothing needed: `wan-exposure` reads the UCI firewall configuration,
  which is the same on fw3 and fw4 routers. It still does not read live rules, and now says so.
