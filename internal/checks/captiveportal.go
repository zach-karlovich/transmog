package checks

// captive-portal: does the uplink reach the internet, or is a hotel login
// page intercepting it?
//
// Two operators' connectivity endpoints (the ones phones and laptops use)
// are fetched over plain HTTP, from the router's WAN side: the connections
// carry Tailscale's bypass mark, so they leave through the hotel even while
// the exit node carries LAN traffic. Plain HTTP is the point: a portal can
// only intercept what it can read. Redirects are not followed.
//
// A pass proves: both operators answered with their exact expected response
// (positive control), so nothing is intercepting the uplink.
//
// When a portal intercepts, or nothing answers at all, the run skips every
// check that needs the internet instead of letting them time out.
//
// One layout cannot be probed that way. A full-tunnel WireGuard interface
// set up the stock OpenWrt way holds the router's default route, so the
// router's own connections go into the tunnel too, and a socket cannot be
// sent around it without changing the routing. There the probes go through
// the tunnel, and silence means "the tunnel or the uplink", which is what
// the result then says (PortalTunnel).

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// PortalProbe is one connectivity endpoint and the answer it always gives
// when nothing is in the way.
type PortalProbe struct {
	Operator string
	URL      string
	Want     func(status int, body []byte) bool
}

// DefaultPortalProbes are Apple's and Google's connectivity checks.
var DefaultPortalProbes = []PortalProbe{
	{Operator: "apple", URL: "http://captive.apple.com/hotspot-detect.html",
		Want: func(status int, body []byte) bool {
			return status == http.StatusOK && strings.Contains(string(body), "<TITLE>Success</TITLE>")
		}},
	{Operator: "google", URL: "http://connectivitycheck.gstatic.com/generate_204",
		Want: func(status int, body []byte) bool { return status == http.StatusNoContent && len(body) == 0 }},
}

// Values that make the run skip internet checks (see Blocked).
const (
	PortalPending = "portal: log in"
	PortalOffline = "no internet"
	// PortalTunnel: nothing answered, and the probes could only go through
	// the tunnel (CaptivePortal.Tunnel).
	PortalTunnel = "no internet through the tunnel"
)

// CaptivePortal probes the uplink for interception.
type CaptivePortal struct {
	Client *http.Client
	Probes []PortalProbe
	// Tunnel names the tunnel the probes go through, on a router whose own
	// traffic it carries; "" when they leave by the uplink.
	Tunnel string
}

func (CaptivePortal) Info() Info {
	return Info{ID: "captive-portal", Category: "connection", Scope: ScopeRouter}
}

type portalAnswer struct {
	op, status, where string
	ok, intercepted   bool
}

func (c CaptivePortal) Run(ctx context.Context) Outcome {
	const expected = "both operators answer untouched"
	answers := make([]portalAnswer, len(c.Probes))
	var wg sync.WaitGroup
	for i, p := range c.Probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i] = c.probe(ctx, p)
		}()
	}
	wg.Wait()

	var ok, intercepted, failed []string
	where := ""
	for _, a := range answers {
		switch {
		case a.ok:
			ok = append(ok, a.op)
		case a.intercepted:
			intercepted = append(intercepted, a.op+": "+a.status)
			if where == "" {
				where = a.where
			}
		default:
			failed = append(failed, a.op+": "+a.status)
		}
	}
	sort.Strings(ok)

	switch {
	case len(intercepted) > 0:
		detail := "the uplink answers for other sites: " + strings.Join(intercepted, ", ")
		if where != "" {
			detail += "; login page at " + where
		}
		detail += "; to log in, flip the switch toward the dot, open any http:// page on a device, then flip it back"
		return Outcome{Status: Warn, Value: PortalPending, Expected: expected, Detail: detail}
	case len(ok) == 0 && c.Tunnel != "":
		return Outcome{Status: Warn, Value: PortalTunnel, Expected: expected,
			Detail: "nothing answered through " + c.Tunnel + ", which carries this router's own traffic too, so the uplink cannot be " +
				"tested apart from it: the tunnel is down, or the uplink has no internet or wants a login; " + strings.Join(failed, ", ")}
	case len(ok) == 0:
		return Outcome{Status: Warn, Value: PortalOffline, Expected: expected,
			Detail: "nothing answered through the uplink: " + strings.Join(failed, ", ")}
	case len(ok) < len(c.Probes) || len(ok) < 2:
		return Outcome{Status: Warn, Value: "inconclusive", Expected: expected,
			Detail: "only " + strings.Join(ok, ", ") + " answered untouched; " + strings.Join(failed, ", ")}
	}
	return Outcome{Status: Pass, Value: "no portal", Expected: expected,
		Detail: "untouched answers from " + strings.Join(ok, " and ")}
}

func (c CaptivePortal) probe(ctx context.Context, p PortalProbe) portalAnswer {
	a := portalAnswer{op: p.Operator}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		a.status = err.Error()
		return a
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.Client.Do(req)
	if err != nil {
		a.status = shortErr(err)
		return a
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxSmallBody))
	if p.Want(resp.StatusCode, body) {
		a.ok = true
		return a
	}
	// Anything else that answered is someone in the path answering for the
	// operator: the definition of a captive portal.
	a.intercepted = true
	a.status = fmt.Sprintf("HTTP %d", resp.StatusCode)
	if loc := resp.Header.Get("Location"); loc != "" {
		if u, err := url.Parse(loc); err == nil && u.Host != "" {
			a.where = u.Scheme + "://" + u.Host
		}
	}
	return a
}

// PortalBlocks reports whether a captive-portal result means the internet
// is out of reach, and why.
func PortalBlocks(r Result) (string, bool) {
	if r.ID != "captive-portal" {
		return "", false
	}
	switch r.Value {
	case PortalPending:
		return "blocked by a captive portal: log in first", true
	case PortalOffline:
		return "the uplink has no internet", true
	case PortalTunnel:
		return "nothing answers through the tunnel: it is down, or the uplink is", true
	}
	return "", false
}

// Blocked wraps a check that cannot run because the internet is out of
// reach: it skips at once with the reason.
type Blocked struct {
	Check
	Reason string
}

func (b Blocked) Run(context.Context) Outcome { return skipped(b.Reason) }

// SkipBlocked replaces the checks in list that need the internet with a
// skip carrying the reason, when r is a captive-portal result that blocks.
//
// With no internet and no portal, dns-resolver still runs. Both portal
// probes are names, so a resolver that answers nothing looks exactly like
// an uplink that carries nothing: the resolver's own row then shows whether
// names resolve at all, and the error if they do not. Behind a portal it
// stays skipped, because a portal answers lookups its own way.
func SkipBlocked(list []Check, r Result) {
	reason, blocked := PortalBlocks(r)
	if !blocked {
		return
	}
	for i, c := range list {
		info := c.Info()
		if info.Needs != NeedsInternet || (r.Value != PortalPending && info.ID == "dns-resolver") {
			continue
		}
		list[i] = Blocked{Check: c, Reason: reason}
	}
}

// NoTunnelReason is why tunnel checks skip under the none profile.
const NoTunnelReason = "no tunnel configured"

// tunnelChecks only make sense with a tunnel: under the none profile they
// skip (see SkipTunnelChecks).
var tunnelChecks = map[string]bool{
	"fail-closed": true, "lan-leak": true, "leak-watch": true, "tailscale-key": true, "tailnet-routes": true,
	"acl-blocked": true, "plex-identity": true, "plex-direct": true, "nas-ping": true,
}

// tailscaleChecks read tailscaled or test the tailnet's ACL.
var tailscaleChecks = map[string]bool{"tailscale-key": true, "tailnet-routes": true, "acl-blocked": true}

// SkipTailscaleChecks replaces the checks of Tailscale itself with a skip,
// for a router whose tunnel is WireGuard and whose Tailscale is not
// running: a stopped Tailscale is then no problem to report.
func SkipTailscaleChecks(list []Check) {
	for i, c := range list {
		if tailscaleChecks[c.Info().ID] {
			list[i] = Blocked{Check: c, Reason: "the tunnel is WireGuard and Tailscale is not running"}
		}
	}
}

// IsTunnelCheck reports whether a check id only makes sense with a tunnel.
func IsTunnelCheck(id string) bool { return tunnelChecks[id] }

// SkipTunnelChecks replaces the tunnel checks in list with a skip that says
// no tunnel is configured, and names the VPN transmog does not check when
// the router uses one.
func SkipTunnelChecks(list []Check, tunnel Tunnel) {
	reason := NoTunnelReason
	if tunnel.Kind == TunnelOther {
		reason += " that transmog checks: the router uses another VPN (" + tunnel.Interface + ")"
	}
	for i, c := range list {
		if tunnelChecks[c.Info().ID] {
			list[i] = Blocked{Check: c, Reason: reason}
		}
	}
}
