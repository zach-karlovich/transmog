# Checks

Checks marked (router) or (laptop) only run there; the rest run in both places.

| Check | A pass means |
|---|---|
| `captive-portal` | (router) No login page in the way. Behind one, checks that need the internet pause. |
| `clock` | The clock agrees with two HTTPS servers within a minute. |
| `on-beryl` | (laptop) The laptop's gateway is the travel router. |
| `client-tunnel` | (laptop) The laptop's own VPN or Tailscale is not carrying the traffic. |
| `egress-ipv4` | Two of three IP echo services see the expected public IP. |
| `egress-udp` | Two of three STUN servers see UDP leave from it too (QUIC, video calls). |
| `egress-ipv6` | No IPv6 route, or IPv6 exits inside the home prefix. |
| `fail-closed` | (router) LAN traffic is in the tunnel. Explains what happens if it drops. |
| `lan-leak` | (router) No live LAN connection leaves through the local network. |
| `dns-path` | (laptop) The laptop's DNS server is the router. |
| `dns-resolver` | The far-end resolver is one you expect (default Quad9). |
| `dns-sinkhole` | Ad domains are blocked, and a normal domain resolves. |
| `private-relay` | iCloud Private Relay is off, so Apple devices use the router's DNS. |
| `plex-direct` | `plex.direct` names resolve, so Plex connects directly. |
| `nas-ping` | The NAS answers (the method used, ICMP or TCP, is shown). |
| `plex-identity` | Plex answers with the pinned identity. |
| `acl-blocked` | Other services at home, and every other tailnet device, are blocked. |
| `svc-<name>` | Your own services answer, or stay blocked, as configured. |
| `tailnet-routes` | (router) The local network's subnet is not approved in your tailnet. |
| `wan-exposure` | (router) Nothing on the router is open to the local network. |
| `wan-identity` | (router) The router uses a random MAC and does not announce its model. |
| `remote-access` | (router) GL's cloud management and remote terminal are off. |
| `firmware` | (router) The model and firmware are ones transmog was verified on. |
| `speed` | Fast enough for 4K. Runs only when asked. |

## The rules behind them

- **No pass without proof.** If a check cannot show its measurement worked, the result is a warning,
  never a pass.
- **Only probe your own gear.** Targets must be tailnet addresses or the router, and nothing is probed
  until Plex's identity (or your pinned service) proves the path reaches home.
- **No single third party decides.** Egress needs independent operators to agree.
- **Report, do not block, unless asked.** Nothing that could cut the internet happens silently.
