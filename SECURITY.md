# Security policy

## Supported versions

Only the latest release gets security fixes. If you run an older build,
update first and check whether the problem is still there.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security**
tab and choose **Report a vulnerability** (GitHub private vulnerability
reporting). Do not open a public issue for a security problem.

A useful report says what you found, the version (`transmog version`), the
router model and firmware if it matters, and the steps to reproduce it.
You will get an answer as soon as the report has been read, and credit in
the release notes if you would like it.

## Threat model

transmog runs on a travel router (or a laptop) and reports on the network's
privacy and security. These are the boundaries it is built around.

**The page is never served on the WAN.** On the router, the web page and API
listen only on the router's LAN address and its own Tailscale address, port
8088. Wildcard addresses are refused. Every address is also checked against
the interface that holds it, before binding and again every 30 seconds: an
address on an uplink (any interface with a default route) is never served,
and an address in 100.64.0.0/10 is served only from a Tailscale interface,
because hotels, phone hotspots and some ISPs hand out carrier-grade NAT
addresses from that same range. On a laptop the page listens on 127.0.0.1
unless told otherwise. The optional `http://transmog/` name is a block in
the router's own web server that answers only requests that arrived on the
LAN address from private, loopback or tailnet sources.

**Browsers are kept honest.** Requests must name a known host (which defeats
DNS rebinding), every state-changing request needs a custom header and a
matching Origin (which defeats cross-site request forgery), and the page
ships a strict Content Security Policy and loads nothing from anywhere else.

**Reading is open, changing is not.** Anyone who can reach the page can read
the reports, history and settings. With `page.mask_ips` on, public addresses
and the Wi-Fi network name are masked on the status page and in the run
history for everyone, signed in or not, including runs stored before masking
was turned on. Only the Settings view shows full values, after sign-in. Changing settings
requires the router's admin password.

**The password never crosses the network.** Sign-in is a challenge-response
modeled on GL.iNet's own: the browser proves it knows the password with an
HMAC over a one-time nonce, keyed with the password's crypt(3) hash. The
router's stored hash never leaves it. Sessions live in memory only, expire
after 15 idle minutes (12 hours at most), and are valid only from the
address that signed in. Failed attempts lock sign-in for that address after
5 tries in 5 minutes, and every failure, from any address, holds sign-in
for one second for everyone, so a flood from many addresses cannot guess
faster than one try a second.

**The stored hash is the secret.** Because the proof is keyed with the
crypt(3) hash, anyone holding the hash can sign in without knowing the
password (the same pass-the-hash property as GL.iNet's own sign-in). The
hash lives in `/etc/shadow`, readable by root only; anyone who can read it
already owns the router. Keep SSH keys and backups of the router's files as
private as the password itself.

**Plain HTTP has limits.** On the LAN the page is served over plain HTTP,
since a router on the move has no certificate a browser would trust for its
LAN address. Someone who can watch your traffic on the LAN, for example on a
shared or open Wi-Fi network, could capture a sign-in and try passwords
against it offline. How fast depends on how the router stores the password:
md5-crypt (`$1$`) is quick to guess, and the settings page says so when that
is the case. Someone active on the LAN, not just listening, could also take
over a signed-in session's cookie or alter the page in transit; the
`wifi-security` check guards that class of attacker by insisting on an
encrypted Wi-Fi with no WPS. Recommendations:

- Sign in over the tailnet (`https://<router's tailnet name>:8088/`): the
  page serves HTTPS there with a certificate from Tailscale, and Tailscale
  encrypts the whole exchange anyway (see below).
- On the LAN, sign in only when the LAN is yours: the router's own Wi-Fi
  with a strong passphrase (WPA2 or WPA3), not a network others share.
- Use a long, unique admin password. If the router stores it as md5-crypt,
  setting a new password through the admin page may store a stronger hash,
  depending on the firmware.
- Sign out when you are done.

**HTTPS on the tailnet address.** When the tailnet has HTTPS certificates
turned on, the router asks its own tailscaled for a certificate for its
tailnet name and serves the page over TLS on the Tailscale address. The
certificate is renewed by tailscaled and re-read daily. Sessions issued over
TLS are marked `Secure` and are never accepted over plain HTTP. Without a
certificate the tailnet address stays plain HTTP, which Tailscale still
encrypts on the wire. The LAN address is always plain HTTP.

**The installer trusts GitHub.** `install.sh` and the release archive reach
you over HTTPS from GitHub; that connection is the trust anchor. The
`SHA256SUMS` file in a release detects a damaged download, not a hostile
one, since it travels the same way.

**Outbound requests.** transmog makes the outbound requests listed in
[docs/privacy.md](docs/privacy.md), such as asking public services for your
egress address. It probes only your own equipment: the router itself and
the tailnet addresses you configure, and probes through the tunnel wait
until transmog has proven the path reaches home. Probe targets must be IP
literals, never host names. It never scans the upstream network.

**Nothing cuts your internet unless you ask.** transmog reports problems; it
does not block traffic by default. The kill switch, which stops LAN traffic
whenever the tunnel is down, is opt-in (`kill_switch`, default false).

**Files on the router.** The config (`/etc/transmog/config.json`), the change
journal and stored reports are written with mode 0600. The config holds no
passwords or keys.
