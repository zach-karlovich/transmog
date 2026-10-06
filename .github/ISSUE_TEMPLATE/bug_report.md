---
name: Bug report
about: Something transmog reported, or did, that looks wrong
labels: bug
---

**What happened**

What you saw, and what you expected instead. If a check is involved, its id (for example
`egress` or `dns-path`) and the detail it showed.

**Router**

- Model:
- Firmware (GL.iNet version, or OpenWrt release):
- transmog version (`transmog version` on the router, or the page footer):
- Tunnel: none, or Tailscale with an exit node on or off

**How to reproduce**

1.
2.

**Output**

The relevant part of `transmog run -v` or `logread -e transmog`, if you have it.

Before pasting, remove anything personal: public IP addresses, tailnet addresses, Wi-Fi names, MAC
addresses and host names. Setting `page.mask_ips` masks most of them on the page. Do not paste your
config file or anything from `/etc/shadow`.

For a security problem, do not open an issue: see [SECURITY.md](../../SECURITY.md).
