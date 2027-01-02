package checks

// The headline in computer mode. It is a branch of its own, so the router's
// headlines cannot change by accident: verdict.go is not touched by it.
//
// "Protected" is claimed only when all of this holds: the default route
// leads into a tunnel, two services agree on an exit address the person
// approved, IPv6 is absent or approved too, and no protection check failed
// or warned. The sentence names the exit, and the report says what was not
// checked.
//
// Unlike the router's, these sentences name addresses and interfaces. A
// computer's report is shown to the person at that computer and is not
// served to a LAN. When the status page comes to computers, it has to mask
// them as it masks every other address.

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
)

// Headlines that only a computer has.
const (
	TitleRouteUnknown   = "Not verified: cannot tell whether the default route is a tunnel"
	TitleNoTunnelHere   = "No tunnel on this computer's default route"
	TitleUntunneled     = "Not protected: default route is not tunneled"
	TitleExitUnapproved = "Not protected: exit is not an address you approved"
	TitleV6Unapproved   = "Not protected: IPv6 exits at an address you did not approve"
	TitleExitUnpinned   = "Not verified: no exit address approved yet"
)

// NotCheckedOnAComputer is what a green result leaves open. It is shown
// under "Protected", so the word is never read as more than it is.
const NotCheckedOnAComputer = "Not checked: apps set to bypass the VPN, and what happens if the tunnel drops."

// computerVerdict is Verdict for a report made in computer mode. The first
// case that matches wins.
func (r Report) computerVerdict() Verdict {
	c := *r.Computer
	failed, warned := r.problems()
	both := append(append([]string{}, failed...), warned...)
	hop := c.Route.V4
	tunneled := hop.State == RouteTunnel
	portal := r.portal()

	// worse gives a headline the worse status of the protection checks:
	// one that describes a state (no tunnel, a tunnel that is off) still
	// turns red when a check failed.
	worse := func(status Status, title string) Verdict {
		switch {
		case len(failed) > 0:
			status = Fail
		case len(warned) > 0 && status == Pass:
			status = Warn
		}
		return Verdict{Status: status, Title: title, IDs: both}
	}

	var v Verdict
	switch {
	case portal != "":
		v = Verdict{Status: Warn, Title: portal, IDs: []string{"captive-portal"}}
	case hop.State == RouteNone:
		v = Verdict{Status: Warn, Title: TitleOffline, IDs: []string{TunnelRouteID}}
	case hop.State == RouteUnknown || hop.State == RouteSplit:
		v = worse(Warn, TitleRouteUnknown)
	case tunneled && c.Expect == ExpectNone:
		v = worse(Warn, TitleOtherVPN)
	case !tunneled && c.Expect == ExpectNone:
		v = worse(Pass, TitleNoTunnelHere)
	case !tunneled && c.Expect == ExpectRequired:
		v = Verdict{Status: Fail, Title: TitleUntunneled, IDs: both}
	case !tunneled:
		v = worse(Warn, TitleUntunneled)
	case c.Pinned && r.status("egress-ipv4") == Fail:
		v = Verdict{Status: Fail, Title: TitleExitUnapproved, IDs: failed}
	case r.status("egress-ipv6") == Fail:
		// Whatever is approved: IPv6 that goes around the tunnel is a
		// way out, also before setup has been run.
		v = Verdict{Status: Fail, Title: TitleV6Unapproved, IDs: failed}
	case len(failed) > 0:
		v = Verdict{Status: Fail, Title: TitleFailing, IDs: failed}
	case !c.Pinned:
		v = Verdict{Status: Warn, Title: TitleExitUnpinned, IDs: warned}
	case r.status("egress-ipv4") != Pass:
		v = Verdict{Status: Warn, Title: TitleUnproven, IDs: warned}
	case len(warned) > 0:
		v = Verdict{Status: Warn, Title: TitleWarnings, IDs: warned}
	default:
		v = Verdict{Status: Pass, Title: TitleProtected}
	}

	v.Code = verdictCodes[v.Title]
	for _, res := range r.Results {
		if res.ID != SpeedID && res.IsHealth() && (res.Status == Fail || res.Status == Warn) {
			v.Health = append(v.Health, res.ID)
		}
	}
	v.Sentence = r.computerSentence(v)
	v.Todo = r.computerTodo(v)
	if v.Title == TitleProtected || v.Title == TitleWarnings {
		v.NotChecked = NotCheckedOnAComputer
	}
	return v
}

// seen is the address a public-address row reports, or "".
func (r Report) seen(id string) string {
	res, _ := r.result(id)
	first, _, _ := strings.Cut(res.Value, ",")
	if _, err := netip.ParseAddr(first); err != nil {
		return ""
	}
	return first
}

// rowNames turns check IDs into the names of their rows.
func rowNames(ids []string) string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id
		if n, ok := Names[id]; ok {
			names[i] = n
		}
	}
	return strings.Join(names, ", ")
}

// expectedBy names where "a tunnel must be up" or "no tunnel" came from.
func (r Report) expectedBy() string {
	if r.ExpectedSource == "flag" {
		return "--expect " + r.ExpectedEgress
	}
	return "expected_egress is " + r.ExpectedEgress
}

func (r Report) computerSentence(v Verdict) string {
	c := *r.Computer
	hop := c.Route.V4
	exit := r.seen("egress-ipv4")
	at := func(lead string) string {
		if exit == "" {
			return ""
		}
		return lead + exit
	}
	var s string
	switch v.Title {
	case TitlePortal:
		s = "The network wants a login before it lets anything through. Open any http:// page in a browser to get the login screen."
		if hop.State == RouteTunnel {
			s += " A VPN that is on may have to be off while you log in."
		}
	case TitleOffline:
		s = "Nothing on the internet answers from this computer, so there is nothing to judge yet."
	case TitleNoTunnelUp:
		s = "Nothing answers through the tunnel (" + orInterface(hop.Interface) + "). It is down, or the network underneath has no internet or wants a login."
	case TitleRouteUnknown:
		if hop.State == RouteSplit {
			s = "The routing table sends part of the internet through " + orInterface(hop.Interface)
			if hop.Also != "" {
				s += " and part through " + orInterface(hop.Also)
			} else {
				s += " and has no route for the rest"
			}
			s += ", so this computer's traffic does not all go one way."
		} else {
			s = "This computer's traffic leaves through " + hop.Via() + at(" and comes out at ") +
				". transmog cannot tell whether that is a tunnel: it says so only when the system itself does."
		}
	case TitleOtherVPN:
		s = "Your settings say no tunnel should carry this computer's traffic (" + r.expectedBy() + "), but the default route leads into one (" +
			orInterface(hop.Interface) + ")" + at(", and it comes out at ") + "."
	case TitleNoTunnelHere:
		s = "This computer's traffic leaves through " + hop.Via() + ", not into a tunnel" + at(", and comes out at ") +
			". transmog looked only at this computer: a router on the way may still send everything into a tunnel. " +
			"To check that router, run transmog on it, or name it in this computer's settings."
		if note := c.Route.IdleNote(); note != "" {
			s += " " + note
		}
	case TitleUntunneled:
		s = "Your traffic leaves through " + hop.Via() + at(" and comes out at ") + "."
		if note := c.Route.IdleNote(); note != "" {
			s += " " + note
		}
		if c.Expect == ExpectRequired {
			s += " Your settings say a tunnel must be up (" + r.expectedBy() + ")."
		} else {
			s += " If you turned the VPN off on purpose, this is what to expect."
		}
	case TitleExitUnapproved:
		s = "Your traffic goes into " + hop.Via() + " but comes out at " + orDash(exit) +
			", which is not an address you approved (" + strings.Join(c.Approved, ", ") +
			"). Either the VPN moved to another exit, or this is not the tunnel you think it is."
	case TitleV6Unapproved:
		exit6 := orDash(r.seen("egress-ipv6"))
		if c.Route.V6.State == RouteTunnel {
			s = "IPv6 goes into a tunnel too, but comes out at " + exit6 + ", which is not an address you approved."
		} else {
			s = "IPv4 goes into the tunnel, but IPv6 leaves through " + c.Route.V6.Via() + " and comes out at " + exit6 +
				": it goes around the tunnel."
		}
	case TitleFailing:
		s = "Failing: " + rowNames(v.IDs) + "."
	case TitleExitUnpinned:
		s = "Your traffic goes into " + hop.Via() + at(" and comes out at ") +
			". transmog calls that protected only after you approve the address in setup."
	case TitleUnproven:
		s = "Your traffic goes into " + hop.Via() +
			", but the services transmog asked did not settle on one address, so where it comes out is not proven."
	default: // Protected, with or without warnings
		s = "Traffic that follows this computer's default route goes into a tunnel and comes out at " + orDash(exit) +
			", the address you approved."
		if v.Title == TitleWarnings {
			s += " Needs a look: " + rowNames(v.IDs) + "."
		}
	}
	// A headline that describes a state takes the worse status of the
	// rows (see computerVerdict), so it says which rows made it worse.
	failed, warned := r.problems()
	switch {
	case v.Title == TitleUntunneled && c.Expect == ExpectRequired:
		// Red by itself: the rows only repeat it.
	case v.Status == Fail && slices.Contains([]string{TitleRouteUnknown, TitleOtherVPN, TitleNoTunnelHere, TitleUntunneled}, v.Title):
		s = joinSentence(s, "Failing: "+rowNames(failed)+".")
	case v.Status == Warn && v.Title == TitleNoTunnelHere:
		s = joinSentence(s, "Needs a look: "+rowNames(warned)+".")
	}
	if len(v.Health) > 0 {
		s = joinSentence(s, "Also needs a look, not a protection problem: "+rowNames(v.Health)+".")
	}
	return s
}

// computerTodo is what to do about a headline: commands to run, never a
// file to write. Every result that is not green ends by naming its help
// page.
func (r Report) computerTodo(v Verdict) []string {
	if v.Status == Pass {
		return nil
	}
	const again = `run "transmog run" again.`
	var todo []string
	switch v.Title {
	case TitlePortal:
		todo = []string{"Open any http:// page in a browser and log in, then " + again}
	case TitleOffline, TitleNoTunnelUp:
		todo = []string{"Get this computer online, then " + again}
	case TitleOtherVPN:
		todo = []string{"Turn the VPN off, or change what you expect: transmog help settings"}
	case TitleUntunneled:
		todo = []string{"Turn the VPN on, then " + again}
	case TitleExitUnapproved:
		todo = []string{
			`If ` + orDash(r.seen("egress-ipv4")) + ` is your VPN's new address, run "transmog setup" to approve it.`,
			"If it is not, your traffic is not leaving where you expect: check the VPN.",
		}
	case TitleV6Unapproved:
		if r.Computer.Route.V6.State == RouteTunnel {
			todo = []string{`If that address is your VPN's, run "transmog setup" to approve it.`}
		} else {
			todo = []string{"Turn IPv6 off for this network, or use a VPN that carries IPv6."}
		}
	case TitleFailing:
		todo = []string{`Run "transmog run -v" to see every failing row in full.`}
	case TitleExitUnpinned:
		todo = []string{`Run "transmog setup". It shows you this address and asks whether to approve it: two questions, about a minute.`}
	case TitleUnproven:
		todo = []string{"A service may have been slow: " + again}
	case TitleWarnings, TitleNoTunnelHere:
		if res, ok := r.result("dns-resolver"); ok && res.Status == Warn && res.Fix != nil {
			todo = []string{`If the DNS resolver is yours, run "transmog setup" to approve it.`}
		} else {
			todo = []string{`Run "transmog run -v" to see the rows marked ! in full.`}
		}
	case TitleRouteUnknown:
		if r.Computer.Route.V4.State == RouteSplit {
			todo = []string{"If your VPN is set to carry only some apps or addresses (a split tunnel), set it to carry everything, then " + again}
		}
	}
	return append(todo, "More about this result: transmog help "+v.Code)
}

// ComputerProfile is the report's expected_egress word for what is expected
// of the tunnel on a computer: the older vocabulary, which scripts and the
// page already know.
func ComputerProfile(expect string) config.Profile {
	switch expect {
	case ExpectRequired, ExpectInUse:
		return config.ProfileHome
	case ExpectOff:
		return config.ProfileDirect
	case ExpectNone:
		return config.ProfileNone
	}
	return config.ProfileUnset
}
