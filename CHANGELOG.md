# Changelog

Versions follow `vMAJOR.MINOR.PATCH`. Until 1.0, a minor version may change the config or the
report format; the notes say how to move over.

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
