package checks

// The verdict is the headline of a report: one title, one sentence, and the
// checks that decided it. It is computed here only; the terminal, the
// journal and the page all show this one, so they never disagree.
//
// The headline is about protection. Speed is left out: a link too slow for
// 4K is worth a look (the speed block marks it) but protects nothing, and a
// headline that warns for it teaches people to ignore the headline. The
// same goes for health checks (a service down, the NAS asleep, DNS slow):
// they are listed in Verdict.Health, never in the headline.
//
// "Protected" is claimed only when a finished run proved that traffic exits
// at home: profile home, and egress-ipv4 confirmed the home address. Direct
// mode and "no tunnel" are never "Protected", and neither is a VPN transmog
// does not check: that one is "Not verified". What is measured is the
// router's own connection (on a laptop, the laptop's; through a WireGuard
// tunnel, probes bound to the tunnel's interface). The path of the LAN
// devices is modeled by fail-closed and watched by lan-leak and leak-watch,
// so the sentence under the headline says "the router's traffic" and "no
// LAN traffic was seen", not more.

import (
	"fmt"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// Verdict is the one-line conclusion of a report.
type Verdict struct {
	Status Status `json:"status"`
	// Code names the headline for scripts, which should match it rather
	// than the title: a title is prose and may be reworded.
	Code  string `json:"code"`
	Title string `json:"title"`
	// Sentence explains the title in plain words. Check IDs in it are
	// written as is, so the page can link them to their rows.
	Sentence string   `json:"sentence,omitempty"`
	IDs      []string `json:"ids,omitempty"` // the checks that decided it
	// Health lists health checks that warned or failed: worth a look,
	// shown in their own block, never in the headline.
	Health []string `json:"health,omitempty"`
	// Todo is what to do about it, one line each, and NotChecked what a
	// green result still leaves open. Computer mode only.
	Todo       []string `json:"todo,omitempty"`
	NotChecked string   `json:"not_checked,omitempty"`
}

// Verdict titles. The page and the journal compare them as strings. They
// use the page's words (mode, home IP, public IP); the config keys belong
// in the sentence, next to what to do.
const (
	TitleLeak       = "Leak: traffic is leaving outside the tunnel"
	TitlePortal     = "Not protected yet: captive portal"
	TitleOffline    = "No internet on the uplink"
	TitleNoTunnelUp = "No internet through the tunnel"
	TitleNoTunnel   = "No tunnel: traffic exits directly"
	TitleOtherVPN   = "Not verified: another VPN is in use"
	TitleDirect     = "Not protected: direct mode"
	TitleFailing    = "Not fully protected"
	TitleOffRouter  = "Not on the travel router"
	TitleNoProfile  = "Not verified: traffic mode not set"
	TitleNoHomeIP   = "Not verified: home IP not set"
	TitleUnproven   = "Not verified: public IP not proven"
	TitleWarnings   = "Protected, with warnings"
	TitleProtected  = "Protected"
	directEgressPfx = "direct " // see DirectByDesign
)

// verdictCodes gives each headline its Verdict.Code. A code, once
// released, keeps its meaning: scripts match on it.
var verdictCodes = map[string]string{
	TitleLeak:       "leak",
	TitlePortal:     "portal",
	TitleOffline:    "offline",
	TitleNoTunnelUp: "tunnel-no-internet",
	TitleNoTunnel:   "no-tunnel",
	TitleOtherVPN:   "other-vpn",
	TitleDirect:     "direct",
	TitleFailing:    "failing",
	TitleOffRouter:  "off-router",
	TitleNoProfile:  "no-profile",
	TitleNoHomeIP:   "no-home-ip",
	TitleUnproven:   "unproven",
	TitleWarnings:   "warnings",
	TitleProtected:  "protected",
	// Computer mode (verdict_computer.go).
	TitleRouteUnknown:   "route-unknown",
	TitleNoTunnelHere:   "no-tunnel-here",
	TitleUntunneled:     "untunneled",
	TitleExitUnapproved: "exit-unapproved",
	TitleV6Unapproved:   "ipv6-unapproved",
	TitleExitUnpinned:   "exit-unpinned",
}

// Headline is one headline a report can carry.
type Headline struct {
	Code, Title string
}

// Headlines lists every headline, the router's first and then the ones
// only a computer has, each group in the order its rules are tried.
func Headlines() []Headline {
	titles := []string{
		TitleLeak, TitlePortal, TitleOffline, TitleNoTunnelUp, TitleOtherVPN, TitleNoTunnel, TitleDirect, TitleFailing,
		TitleOffRouter, TitleNoProfile, TitleNoHomeIP, TitleUnproven, TitleWarnings, TitleProtected,
		TitleRouteUnknown, TitleNoTunnelHere, TitleUntunneled, TitleExitUnapproved, TitleV6Unapproved, TitleExitUnpinned,
	}
	out := make([]Headline, len(titles))
	for i, t := range titles {
		out[i] = Headline{Code: verdictCodes[t], Title: t}
	}
	return out
}

// status returns the status of one check, or "" when it is not in the report.
func (r Report) status(id string) Status {
	if res, ok := r.result(id); ok {
		return res.Status
	}
	return ""
}

func (r Report) result(id string) (Result, bool) {
	for _, res := range r.Results {
		if res.ID == id {
			return res, true
		}
	}
	return Result{}, false
}

// portal returns the headline when the uplink is blocked, else "".
func (r Report) portal() string {
	for _, res := range r.Results {
		if _, blocked := PortalBlocks(res); blocked {
			switch res.Value {
			case PortalPending:
				return TitlePortal
			case PortalTunnel:
				return TitleNoTunnelUp
			}
			return TitleOffline
		}
	}
	return ""
}

// Verdict summarizes the report: title, sentence, deciding checks and the
// health checks that need a look.
func (r Report) Verdict() Verdict {
	if platform.ComputerMode && r.Scope == ScopeComputer && r.Computer != nil {
		return r.computerVerdict()
	}
	v := r.verdict()
	v.Code = verdictCodes[v.Title]
	for _, res := range r.Results {
		if res.ID != SpeedID && res.IsHealth() && (res.Status == Fail || res.Status == Warn) {
			v.Health = append(v.Health, res.ID)
		}
	}
	v.Sentence = r.sentence(v)
	return v
}

// problems lists the protection checks that failed and warned. Under the
// direct profile, egress that only restates direct mode is left out.
func (r Report) problems() (failed, warned []string) {
	direct := r.ExpectedEgress == string(config.ProfileDirect)
	for _, res := range r.Results {
		if res.ID == SpeedID || res.IsHealth() || (direct && DirectByDesign(res)) {
			continue
		}
		switch res.Status {
		case Fail:
			failed = append(failed, res.ID)
		case Warn:
			warned = append(warned, res.ID)
		}
	}
	return failed, warned
}

func (r Report) verdict() Verdict {
	failed, warned := r.problems()
	profile := config.Profile(r.ExpectedEgress)
	portal := r.portal()
	switch {
	case r.status("lan-leak") == Fail:
		return Verdict{Status: Fail, Title: TitleLeak, IDs: failed}
	case portal != "":
		return Verdict{Status: Warn, Title: portal, IDs: append(failed, "captive-portal")}
	case r.Tunnel == TunnelOther && (profile == config.ProfileNone || profile == config.ProfileDirect) && !r.OffRouter:
		// The router sends LAN traffic into a VPN that no check looked
		// at: neither "exits directly" nor "Protected" was shown.
		v := Verdict{Status: Warn, Title: TitleOtherVPN, IDs: append(failed, warned...)}
		if len(failed) > 0 {
			v.Status = Fail
		}
		return v
	case profile == config.ProfileNone && !r.OffRouter:
		// Nothing to protect: the status is the security settings' own.
		// Off the router the results describe another network, which
		// says so first, as under direct.
		v := Verdict{Status: Pass, Title: TitleNoTunnel, IDs: append(failed, warned...)}
		switch {
		case len(failed) > 0:
			v.Status = Fail
		case len(warned) > 0:
			v.Status = Warn
		}
		return v
	case profile == config.ProfileDirect && !r.OffRouter:
		// Its own egress warnings are the mode itself, so they are not listed.
		v := Verdict{Status: Warn, Title: TitleDirect, IDs: append(failed, warned...)}
		if len(failed) > 0 {
			v.Status = Fail
		}
		return v
	case len(failed) > 0:
		return Verdict{Status: Fail, Title: TitleFailing, IDs: failed}
	case r.OffRouter:
		return Verdict{Status: Warn, Title: TitleOffRouter, IDs: warned}
	case profile != config.ProfileHome:
		return Verdict{Status: Warn, Title: TitleNoProfile, IDs: warned}
	case r.homeIPUnset():
		return Verdict{Status: Warn, Title: TitleNoHomeIP, IDs: warned}
	case !r.egressProven():
		return Verdict{Status: Warn, Title: TitleUnproven, IDs: warned}
	case len(warned) > 0:
		return Verdict{Status: Warn, Title: TitleWarnings, IDs: warned}
	}
	return Verdict{Status: Pass, Title: TitleProtected}
}

// homeIPUnset reports whether egress-ipv4 expected home without a home_ip
// to compare with.
func (r Report) homeIPUnset() bool {
	res, ok := r.result("egress-ipv4")
	return ok && res.Expected == ExpectHomeIPUnset
}

// egressProven reports whether egress-ipv4 showed traffic exiting at home:
// a pass, or the warning that home_ip is out of date while traffic exits at
// the exit node's own address (its fix offers the new home_ip).
func (r Report) egressProven() bool {
	res, ok := r.result("egress-ipv4")
	if !ok {
		return false
	}
	return res.Status == Pass || (res.Status == Warn && res.Fix != nil && res.Fix.Key == "home_ip")
}

// DirectByDesign reports whether a result only restates direct mode (egress
// that is not tunneled), which the direct headline already says.
func DirectByDesign(r Result) bool {
	return r.Status == Warn && strings.HasPrefix(r.Detail, directEgressPfx)
}

// sentence explains a verdict in one or two plain sentences.
func (r Report) sentence(v Verdict) string {
	src := r.ExpectedSource
	switchWired := strings.Contains(src, "switch")
	var s string
	switch v.Title {
	case TitlePortal:
		switch {
		case r.ExpectedEgress == string(config.ProfileDirect) && switchWired:
			return "The network wants a login. Open any http:// page on a device to get the login screen. " +
				"Traffic stays direct and unprotected until the switch is moved away from the dot."
		case r.ExpectedEgress == string(config.ProfileHome) && switchWired:
			return "The network wants a login. Flip the switch toward the dot, open any http:// page on a device " +
				"to get the login screen, then flip it back. Checks resume on their own."
		case r.ExpectedEgress == string(config.ProfileHome) && r.Tunnel == TunnelWireGuard:
			return "The network wants a login. Turn the WireGuard client off, open any http:// page on a device " +
				"to get the login screen, then turn it back on. Checks resume on their own."
		case r.ExpectedEgress == string(config.ProfileHome):
			return "The network wants a login. Turn the exit node off, open any http:// page on a device " +
				"to get the login screen, then turn it back on. Checks resume on their own."
		}
		return "The network wants a login. Open any http:// page on a device to get the login screen. Checks resume on their own."
	case TitleOffline:
		return "Nothing answers through the router's uplink. Checks that need the internet are paused until it does, except dns-resolver, which shows whether names still resolve."
	case TitleNoTunnelUp:
		return "Nothing answers through the WireGuard tunnel, and on this router the tunnel carries the router's own traffic too, " +
			"so the uplink cannot be tested apart from it. The tunnel is down (wireguard shows its last handshake), or the uplink has " +
			"no internet or wants a login: to log in, turn the WireGuard client off, open any http:// page on a device, then turn it back on. " +
			"Checks that need the internet are paused until something answers."
	case TitleLeak, TitleFailing:
		// Check IDs only: a value here (a public address) would reach the
		// run history, which is served without the masking pass.
		return "Failing: " + strings.Join(v.IDs, ", ") + "."
	case TitleOffRouter:
		return "This device's gateway is another router, so these results describe that network, not the travel setup."
	case TitleDirect:
		s = directWhy(src)
		if len(v.IDs) > 0 {
			s += " Also needs a look: " + strings.Join(v.IDs, ", ") + "."
		}
		return s
	case TitleOtherVPN:
		s = "The router sends LAN traffic into a VPN that transmog does not check (" + r.TunnelInterface +
			"), so where that traffic exits and whether any of it leaks are not verified. The router's security settings are still checked."
		if len(v.IDs) > 0 {
			s += " Needs a look: " + strings.Join(v.IDs, ", ") + "."
		}
		if len(v.Health) > 0 {
			s = joinSentence(s, "Also needs a look, not a protection problem: "+strings.Join(v.Health, ", ")+".")
		}
		return s
	case TitleNoTunnel:
		// The posture line under the headline names the issues.
		s = "No tunnel is set up, so the local network and its provider can see where traffic goes."
		if len(v.Health) > 0 {
			s = joinSentence(s, "Also needs a look, not a protection problem: "+strings.Join(v.Health, ", ")+".")
		}
		return s
	case TitleNoProfile:
		s = "transmog cannot tell whether traffic should exit at home or directly: set the mode (expected_egress) in Settings, or pass --expect."
	case TitleNoHomeIP:
		s = "Traffic should exit at home, but the home IP (home_ip) is not set, so the public IP cannot be compared with it. Set it in Settings."
	case TitleUnproven:
		s = "Traffic should exit at home, but two independent observers did not agree on the public IP, so that is not proven."
	default: // Protected, with or without warnings
		s = r.provenSoFar()
	}
	if len(v.IDs) > 0 {
		s = joinSentence(s, "Needs a look: "+strings.Join(v.IDs, ", ")+".")
	}
	if len(v.Health) > 0 {
		s = joinSentence(s, "Also needs a look, not a protection problem: "+strings.Join(v.Health, ", ")+".")
	}
	return s
}

// directWhy says why traffic is direct and how to send it home, from how
// the profile was decided.
func directWhy(source string) string {
	const exposed = "traffic leaves through this network without the tunnel, so the network can see where it goes."
	switch {
	case strings.Contains(source, "WireGuard client off"):
		return "The WireGuard client is turned off in the router's settings: " + exposed + " Turn it on to send traffic home."
	case strings.Contains(source, "tailscale disabled"):
		return "Tailscale is turned off in the router's settings: " + exposed + " Turn it on and set the exit node " +
			"to send traffic home."
	case strings.Contains(source, "tunnel configured"):
		return "Tailscale is not connected on the router: " + exposed + " Start it and choose an exit node to send traffic home."
	case strings.Contains(source, "switch off"):
		return "The side switch is toward the dot: " + exposed + " Move it away from the dot to send traffic home."
	case strings.HasPrefix(source, "router"):
		return "No exit node is set: " + exposed + " Move the side switch away from the dot, or set the exit node " +
			"in the router's Tailscale settings, to send traffic home."
	case strings.HasPrefix(source, "tailscale"):
		return "Tailscale runs without an exit node: " + exposed + " Choose an exit node to send traffic home."
	}
	return "Direct egress is expected: " + exposed
}

// provenSoFar lists, in plain words, what the passing checks proved.
func (r Report) provenSoFar() string {
	var parts []string
	if r.status("egress-ipv4") == Pass {
		// The probe is this machine's own connection: the router's, or a
		// client's through the router.
		who := "this device's"
		if r.Scope == ScopeRouter {
			who = "the router's"
		}
		if r.Tunnel == TunnelWireGuard {
			// The probes were bound to the tunnel's interface.
			parts = append(parts, "traffic sent into the WireGuard tunnel exits at home")
		} else {
			parts = append(parts, who+" traffic exits at home")
		}
	}
	if r.status("lan-leak") == Pass {
		parts = append(parts, "no LAN traffic was seen leaving outside the tunnel")
	}
	if r.status("dns-sinkhole") == Pass {
		parts = append(parts, "ads are blocked")
	}
	if r.status("plex-identity") == Pass {
		parts = append(parts, "Plex answers")
	}
	if r.status("acl-blocked") == Pass {
		parts = append(parts, "the tailnet ACL holds")
	}
	if len(parts) == 0 {
		return ""
	}
	s := joinWords(parts)
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// joinWords joins with commas and a final "and".
func joinWords(a []string) string {
	if len(a) < 2 {
		return strings.Join(a, "")
	}
	return strings.Join(a[:len(a)-1], ", ") + " and " + a[len(a)-1]
}

func joinSentence(a, b string) string {
	if a == "" {
		return b
	}
	return a + " " + b
}

// Posture is the state of the security settings, apart from any tunnel:
// the router's exposure, Wi-Fi, remote access and identity, IPv6 and DNS,
// and on a laptop whether it is behind the router.
type Posture struct {
	Status Status   `json:"status"` // skip when none of its checks ran
	Title  string   `json:"title"`
	IDs    []string `json:"ids,omitempty"` // the checks with a problem
}

// postureChecks are the protection checks that make up Posture.
var postureChecks = map[string]bool{
	"wan-exposure": true, "wifi-security": true, "remote-access": true, "wan-identity": true,
	"egress-ipv6": true, "dns-path": true, "dns-resolver": true, "on-router": true, "client-tunnel": true,
}

// Posture summarizes the security settings checks.
func (r Report) Posture() Posture {
	what := "Router security"
	switch r.Scope {
	case ScopeClient:
		what = "Network security"
	case ScopeComputer:
		what = "This computer's IPv6 and DNS"
	}
	p := Posture{Status: Skip}
	for _, res := range r.Results {
		if !postureChecks[res.ID] || res.IsHealth() || res.Status == Skip || res.Status == "" {
			continue
		}
		p.Status = Worst(p.Status, res.Status)
		if res.Status == Warn || res.Status == Fail {
			p.IDs = append(p.IDs, res.ID)
		}
	}
	switch n := len(p.IDs); {
	case p.Status == Skip:
		p.Title = what + ": not checked"
	case n == 0:
		p.Title = what + ": no issues"
	case n == 1:
		p.Title = what + ": 1 issue"
	default:
		p.Title = fmt.Sprintf("%s: %d issues", what, n)
	}
	return p
}
