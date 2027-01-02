package main

// `transmog setup` on a computer judged on its own. It looks at where this
// computer's traffic comes out and who answers DNS, asks whether to approve
// each, and writes the settings file. Its rules:
//
//   - approving takes a typed letter; Enter alone approves nothing;
//   - it never offers an address for approval while the default route is
//     not a tunnel: that address is the person's own connection, and
//     approving it would make every later "Protected" false;
//   - run again, it shows what is approved and changes only what is
//     changed;
//   - the new file must load before it replaces the old one.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/ui"
)

// Layout of a question: its text starts at column 11 and stays within
// column 76; addresses and options are set in from it.
const (
	askPad   = "          "
	askWidth = 66
)

// lookAtExit reads the route and asks the services. A variable, so tests
// can say what is seen.
var lookAtExit = agent.LookAtExit

// option is one answer a question takes.
type option struct{ key, label string }

// asker writes questions and reads answers. Its style adds weight and
// color on a terminal that takes them: the question stands out, the
// address is the one bold thing under it, and the letters to type have a
// color of their own.
type asker struct {
	in  *bufio.Reader
	out io.Writer
	s   ui.Style
}

func (a asker) blank() { fmt.Fprintln(a.out) }

func (a asker) head(step, question string) {
	fmt.Fprintf(a.out, "\n%s%s  %s\n\n", helpPad, a.s.Faint(step), a.s.Title(question))
}

// shown sets one address off from the text, with a note beside it.
func (a asker) shown(addr, note string) {
	line := askPad + "    " + a.s.Value(addr)
	if note != "" {
		line += "     " + a.s.Faint(note)
	}
	fmt.Fprintln(a.out, line)
}

func (a asker) para(text string) {
	for _, l := range wrapText(text, askWidth) {
		fmt.Fprintln(a.out, askPad+l)
	}
}

// choose lists the options and reads one of their letters. Anything else,
// Enter alone included, is asked again. With help, ? is one more option: it
// explains how to decide, and asks again. "" when the input has ended.
func (a asker) choose(opts []option, help ...string) string {
	if len(help) > 0 {
		opts = append(slices.Clone(opts), option{"?", "help me decide"})
	}
	list := func() {
		for _, o := range opts {
			fmt.Fprintf(a.out, "%s  %s  %s\n", askPad, a.s.Key(o.key), o.label)
		}
	}
	list()
	for {
		answer, ok := prompt(a.in, a.out, askPad)
		if !ok {
			return ""
		}
		if len(help) > 0 && (answer == "?" || answer == "help") {
			for _, p := range help {
				a.blank()
				a.para(p)
			}
			a.blank()
			list()
			continue
		}
		for _, o := range opts {
			if answer == o.key && o.key != "?" {
				return o.key
			}
		}
		a.para("Type one of the letters above, then Enter.")
	}
}

// What ? says at each question: what an approval is for, when to give it,
// and that skipping is safe. Short, because it is read in the middle of a
// question.
var (
	helpExitSeen = []string{
		`transmog calls this computer protected only while its traffic goes into a tunnel and comes out at an address approved here.`,
		`Answer y if the VPN or exit node that is on right now is the one you use. You do not need to recognize the number: with an exit node at home it is your home's own address. A VPN service moves you between exits, so run "transmog setup" again when it does.`,
		`Answer s if you are not sure. Nothing is approved, and "transmog run" goes on showing the address without judging it.`,
	}
	helpExitApproved = []string{
		`This address is approved already, so there is nothing to decide: answer s. Answer e to add another exit, a second VPN server for example.`,
	}
	helpExitUnsettled = []string{
		`transmog offers an address for approval only when two services that do not belong together agree on it. Answer r to ask them again.`,
		`Answer s if it stays this way. Nothing is approved, and "transmog run -v" shows what each service said.`,
	}
	helpNoTunnel = []string{
		`transmog offers an address for approval only while it sees your traffic go into a tunnel. The address your traffic comes out at now is this network's own, and approving it would let transmog call any connection from here protected.`,
		`Turn your VPN or exit node on, then answer r. If this computer has no VPN of its own, answer s: "transmog run" then reports where your traffic comes out and does not judge it.`,
	}
	helpResolver = []string{
		`A DNS resolver turns the names of sites into addresses, so whoever runs it sees every site this computer looks up. Once one is approved, transmog warns when another answers, a hotel network's for example.`,
		`transmog sees the resolver the way the internet does, at its public address, and says what that address shows. The same address as your exit: it runs on your exit's network, a Pi-hole or a router there. This computer's own address: this computer does the lookups itself. The same public address as this computer, or on its network: a machine in this network does. No words: a service elsewhere, such as Cloudflare or Quad9. A resolver that uses IPv4 and IPv6 shows up at an address of each.`,
		`Answer y if that is the resolver you expect. One in your own network or at your exit is approved at that address alone. When the address changes, "transmog run" shows the new one beside the approved one and setup asks again. A service elsewhere is approved as a range, because it answers from several addresses close together.`,
		`Answer s if you are not sure. "transmog run" then shows the resolver without judging it, and the best headline is "Protected, with warnings".`,
	}
)

// enter reads an address or a range, until parse takes it. ok is false
// when nothing was entered.
func (a asker) enter(parse func(string) (string, error)) (value string, ok bool) {
	for {
		fmt.Fprintf(a.out, "%sAddress or range (Enter alone goes back): ", askPad)
		line, err := a.in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if err != nil {
				fmt.Fprintln(a.out)
			}
			return "", false
		}
		value, perr := parse(line)
		if perr == nil {
			return value, true
		}
		a.para(fmt.Sprintf("%q cannot be used: it %v.", line, perr)) // every reason reads "must be ..."
	}
}

// computerSetup asks the two questions and writes the settings file at
// path. saved is false when nothing was changed.
func computerSetup(path string, in *bufio.Reader, stdout, stderr io.Writer) (saved bool, code int) {
	doc := map[string]any{}
	cfg := config.Default()
	raw, err := os.ReadFile(path)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// There, but not readable: never treated as absent, or setup
		// would write over settings it has not seen.
		fmt.Fprintf(stderr, "transmog setup: cannot read %s (%v).\n", shown(path), err)
		return false, exitUsage
	}
	if exists {
		if len(bytes.TrimSpace(raw)) == 0 {
			raw = []byte("{}") // an empty file is empty settings
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			fmt.Fprintf(stderr, "transmog setup: %s is not valid JSON (%v). Fix it or move it away first.\n", shown(path), err)
			return false, exitUsage
		}
		if cfg, err = config.Parse(raw); err != nil {
			fmt.Fprintf(stderr, "transmog setup: %s has problems. Fix them first:\n", shown(path))
			for _, p := range config.Errors(err) {
				fmt.Fprintln(stderr, "  "+p)
			}
			return false, exitUsage
		}
	}

	a := asker{in, stdout, styleFor(stdout)}
	look := func() agent.ExitNow {
		fmt.Fprintf(stdout, "\n%s%s", helpPad, a.s.Faint("Looking at this computer's connection ..."))
		now := lookAtExit(context.Background(), cfg)
		fmt.Fprintln(stdout, a.s.Faint(" done."))
		return now
	}
	now := look()

	exits, exitsChanged, now := a.askExit(now, look, list(doc, "exit_ips"), checks.Pins(cfg.Exits))
	resolvers, resolversChanged := a.askResolver(now, list(doc, "dns", "resolver_cidrs"), cfg.ApprovedResolvers)
	if !exitsChanged && !resolversChanged {
		fmt.Fprintf(stdout, "\n%sNothing was changed.\n", helpPad)
		return false, exitOK
	}
	if exitsChanged {
		setList(doc, exits, "exit_ips")
	}
	if resolversChanged {
		setList(doc, resolvers, "dns", "resolver_cidrs")
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err == nil {
		cfg, err = config.Parse(out)
	}
	if err != nil {
		fmt.Fprintf(stderr, "\ntransmog setup: those settings would not load, so nothing was changed:\n")
		for _, p := range config.Errors(err) {
			fmt.Fprintln(stderr, "  "+p)
		}
		return false, exitUsage
	}
	kept, err := replaceSettings(path, out, exists && len(bytes.TrimSpace(raw)) > len("{}"))
	if err != nil {
		fmt.Fprintf(stderr, "\ntransmog setup: %v. Nothing was changed.\n", err)
		return false, exitFail
	}

	fmt.Fprintf(stdout, "\n%s%s to %s\n\n", helpPad, a.s.Good("Saved"), shown(path))
	for _, row := range approvedRows(cfg) {
		fmt.Fprintf(stdout, "      %-16s%s\n", row[0], row[1])
	}
	if kept != "" {
		fmt.Fprintf(stdout, "\n%sThe settings as they were are in %s\n", helpPad, shown(kept))
	}
	return true, exitOK
}

// askExit is question 1: where traffic should come out. It returns the new
// exit_ips when changed, and what was seen last, since "look again" looks
// again.
func (a asker) askExit(now agent.ExitNow, look func() agent.ExitNow, have []string, pins checks.Pins) (exits []string, changed bool, _ agent.ExitNow) {
	const example = "a range like 203.0.113.0/24"
	for {
		a.head("1 of 2", "Where should your traffic come out?")
		if len(pins) > 0 {
			a.para("Approved now: " + strings.Join(pins.Strings(), ", "))
			a.blank()
		}
		hop := now.Route.V4
		var offered, fresh []netip.Prefix
		var opts []option
		help := helpNoTunnel
		switch {
		case hop.State == checks.RouteTunnel && now.V4.Addr.IsValid():
			// The only case with something to approve: the route is a
			// tunnel, and the services agree on where it comes out.
			offered = seenExits(now)
			for _, p := range offered {
				if !pins.Contains(p.Addr()) {
					fresh = append(fresh, p)
				}
			}
			// What a person knows is which VPN they turned on, not what its
			// address is: the question is put that way round.
			it := "it"
			if len(fresh) > 1 {
				it = "them"
			}
			into, whose := "a tunnel ("+hop.Interface+")", "If the VPN that is on now is the one you use, approve "+it+"."
			if hop.Software == "Tailscale" {
				into, whose = "Tailscale ("+hop.Interface+")", "If that is the exit node you use, approve "+it+"."
			}
			a.para("Right now it goes into " + into + " and comes out at")
			a.blank()
			a.addresses(now, offered)
			a.blank()
			if len(offered) > 1 {
				a.para("An IPv6 address changes within its network, so approving it approves that network: " + offered[1].String() + ".")
				a.blank()
			}
			help = helpExitSeen
			switch {
			case len(fresh) == 0:
				a.para("That is already approved.")
				a.blank()
				opts = []option{{"e", "enter another address or range"}, {"s", "skip: keep what is approved"}}
				help = helpExitApproved
			case len(have) == 0:
				a.para(whose)
				a.blank()
				opts = []option{{"y", "approve " + it}, {"e", "enter a different address or range"}, {"s", "skip for now"}}
			default:
				a.para(whose)
				a.blank()
				opts = []option{
					{"y", "approve " + it + " too"},
					{"o", "approve only " + it + ": drop " + strings.Join(have, ", ")},
					{"e", "enter a different address or range"},
					{"s", "skip: keep what is approved"},
				}
			}
		case hop.State == checks.RouteTunnel:
			a.para("Right now it goes into " + hop.Via() + ", but the services transmog asked did not settle on where it comes out" + because(now.V4.Reason) + ".")
			a.blank()
			opts = []option{{"r", "look again"}, {"e", "enter the address myself, or " + example}, {"s", "skip for now"}}
			help = helpExitUnsettled
		case hop.State == checks.RouteDirect:
			text := "Right now your traffic does not go into a tunnel. It leaves through " + hop.Via()
			if now.V4.Addr.IsValid() {
				text += " and comes out at " + now.V4.Addr.String() + ", most likely this network's own address."
			} else {
				text += "."
			}
			a.para(text)
			a.blank()
			// Not every computer has a VPN: one at home may only want its
			// resolver watched. Skipping is an answer, not an omission.
			opts = []option{{"r", "my VPN is on now: look again"}, {"e", "enter the VPN's address myself"}, {"s", "skip: no VPN on this computer, or not now"}}
		case hop.State == checks.RouteNone:
			a.para("Right now this computer has no route to the internet, so there is nothing to look at.")
			a.blank()
			opts = []option{{"r", "look again"}, {"e", "enter the VPN's address myself"}, {"s", "skip for now"}}
		default:
			a.para("Right now transmog cannot tell whether your traffic goes into a tunnel, so it offers no address to approve. \"transmog help route-unknown\" says why.")
			a.blank()
			opts = []option{{"r", "look again"}, {"e", "enter the VPN's address myself"}, {"s", "skip for now"}}
		}

		switch a.choose(opts, help...) {
		case "y":
			return addAll(have, exitStrings(fresh)...), true, now
		case "o":
			return exitStrings(offered), true, now
		case "e":
			if value, ok := a.enter(exitEntry); ok {
				return addAll(have, value), true, now
			}
		case "r":
			now = look()
		default:
			return nil, false, now
		}
	}
}

// askResolver is question 2: who should answer DNS.
func (a asker) askResolver(now agent.ExitNow, have []string, approved []netip.Prefix) (resolvers []string, changed bool) {
	for {
		a.head("2 of 2", "Which DNS resolver should answer?")
		if len(approved) > 0 {
			a.para("Approved now: " + strings.Join(checks.Pins(approved).Strings(), ", "))
			a.blank()
		}
		var opts []option
		var offers, fresh []netip.Prefix
		switch {
		case len(now.Resolvers) == 0:
			why := ""
			if now.ResolverErr != nil {
				why = because(now.ResolverErr.Error())
			}
			a.para("Right now transmog could not find out who answers DNS" + why + ".")
			a.blank()
			opts = []option{{"e", "enter the resolver's address or range myself"}, {"s", "skip for now"}}
		default:
			// One fact a person can use without knowing any address: where
			// the resolver sits. transmog sees it from outside, so a
			// Pi-hole at home shows up at the home's public address, and a
			// computer that does its own lookups at its own.
			place, width := "", 0
			for _, r := range now.Resolvers {
				offers = append(offers, resolverOffer(now, r))
				if !checks.Pins(approved).Contains(r) {
					fresh = append(fresh, resolverOffer(now, r))
				}
				width = max(width, len(r.String()))
				if p, _ := resolverPlace(now, r); place == "" || p == "here" {
					place = p
				}
			}
			at := "Right now your lookups are done by a resolver at"
			if len(now.Resolvers) > 1 {
				at = "Right now your lookups are done by a resolver that uses IPv4 and IPv6, at"
			}
			a.para(at)
			a.blank()
			for _, r := range now.Resolvers {
				_, note := resolverPlace(now, r)
				a.shown(r.String()+strings.Repeat(" ", width-len(r.String())), note)
			}
			a.blank()
			// The words beside an address say where it sits, and that is
			// all a person needs to decide; "?" has the rest. A sentence is
			// spent only where the address says nothing.
			hint := ""
			switch {
			case place != "":
			case now.Route.V4.State != checks.RouteTunnel:
				hint = "If you use a VPN, a different resolver may answer while it is on."
			default:
				hint = "If that is the one you expect, approve it."
			}
			// "as" names a range wider than the address shown; an address
			// approved as itself needs no words.
			as := ""
			if !slices.ContainsFunc(fresh, netip.Prefix.IsSingleIP) || len(fresh) > 1 {
				as = ", as " + strings.Join(checks.Pins(fresh).Strings(), " and ")
			}
			if len(fresh) > 0 && hint != "" {
				a.para(hint)
				a.blank()
			}
			switch {
			case len(fresh) == 0:
				a.para("That is already approved.")
				a.blank()
				opts = []option{{"e", "enter another address or range"}, {"s", "skip: keep what is approved"}}
			case len(have) == 0:
				opts = []option{{"y", "approve it" + as}, {"e", "enter a different address or range"}, {"s", "skip for now"}}
			default:
				opts = []option{
					{"y", "approve it too" + as},
					{"o", "approve only it: drop " + strings.Join(have, ", ")},
					{"e", "enter a different address or range"},
					{"s", "skip: keep what is approved"},
				}
			}
		}

		switch a.choose(opts, helpResolver...) {
		case "y":
			return addAll(have, ranges(fresh)...), true
		case "o":
			return ranges(offers), true
		case "e":
			if value, ok := a.enter(resolverEntry); ok {
				return addAll(have, value), true
			}
		default:
			return nil, false
		}
	}
}

// seenExits is what can be approved from what was seen: the IPv4 address,
// and the network of the IPv6 address when IPv6 goes into a tunnel too.
// Call it only when the IPv4 route is a tunnel.
func seenExits(now agent.ExitNow) []netip.Prefix {
	out := []netip.Prefix{netip.PrefixFrom(now.V4.Addr, now.V4.Addr.BitLen())}
	if now.Route.V6.State == checks.RouteTunnel && now.V6.Addr.IsValid() {
		if p, err := now.V6.Addr.Prefix(64); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// addresses lists what was seen, with how many services agreed.
func (a asker) addresses(now agent.ExitNow, offered []netip.Prefix) {
	width := len(now.V4.Addr.String())
	if len(offered) > 1 {
		width = max(width, len(now.V6.Addr.String()))
	}
	pad := func(addr netip.Addr) string { return strings.Repeat(" ", width-len(addr.String())) }
	a.shown(now.V4.Addr.String(), pad(now.V4.Addr)+fmt.Sprintf("%d of %d services agree", now.V4.Agree, now.V4.Asked))
	if len(offered) > 1 {
		a.shown(now.V6.Addr.String(), pad(now.V6.Addr)+fmt.Sprintf("IPv6, %d of %d agree", now.V6.Agree, now.V6.Asked))
	}
}

// resolverPlace says where a resolver sits, as far as its address alone
// can: at the exit, on this computer ("here") or inside this network, with
// the few words shown next to the address. Both are empty when the address
// says nothing. It is an aid to the person deciding, never a verdict.
func resolverPlace(now agent.ExitNow, r netip.Addr) (place, note string) {
	direct4 := now.Route.V4.State == checks.RouteDirect
	direct6 := now.Route.V6.State == checks.RouteDirect
	switch {
	case now.Route.V4.State == checks.RouteTunnel:
		if r == now.V4.Addr || r == now.V6.Addr {
			return "exit", "the same address as your exit"
		}
	case r.Is6() && direct6 && r == now.V6.Addr:
		// No address translation stands between an IPv6 address and the
		// machine that holds it.
		return "here", "this computer's own address"
	case r.Is4() && direct4 && r == now.V4.Addr:
		return "network", "the same public address as this computer"
	case r.Is6() && direct6 && now.V6.Addr.IsValid() && sameSubnet(r, now.V6.Addr):
		return "network", "on this computer's own network"
	}
	return "", ""
}

// resolverOffer is the range approved for a resolver seen at r. One whose
// place is known is approved as narrowly as its address allows: the one
// IPv4 address, or the IPv6 network it is in (an IPv6 address changes
// within its network). When that changes, the next run shows the new
// address beside the approved one and setup asks again: a change of
// resolver is what this check is for, so it is put to the person, not
// absorbed by a wide range. A resolver elsewhere is a service that answers
// from many addresses close together, and keeps the wider range.
func resolverOffer(now agent.ExitNow, r netip.Addr) netip.Prefix {
	if place, _ := resolverPlace(now, r); place != "" {
		bits := r.BitLen()
		if r.Is6() {
			bits = 64
		}
		if p, err := r.Prefix(bits); err == nil {
			return p
		}
	}
	return checks.ResolverRange(r)
}

// ranges writes prefixes the way the settings file holds them: always with
// their length, a single address too.
func ranges(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// sameSubnet reports whether two IPv6 addresses share their first 64 bits,
// the part that names one network.
func sameSubnet(a, b netip.Addr) bool {
	p, err := a.Prefix(64)
	return err == nil && p.Contains(b)
}

// because is " (reason)", or nothing without one.
func because(reason string) string {
	if reason == "" {
		return ""
	}
	return " (" + reason + ")"
}

// exitEntry reads an exit a person typed, as a range.
func exitEntry(s string) (string, error) {
	p, err := config.ParseExit(s)
	if err != nil {
		return "", err
	}
	return exitStrings([]netip.Prefix{p})[0], nil
}

// resolverEntry reads a resolver a person typed: an address or a range.
func resolverEntry(s string) (string, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, addrErr := netip.ParseAddr(s)
		if addrErr != nil {
			return "", errors.New("must be an IP address or a range like 198.51.100.0/24, as numbers")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !config.IsPublic(p.Addr()) {
		// What is compared is the resolver as the internet sees it, which
		// is never the address in this computer's network settings.
		return "", errors.New("must be a public address: the resolver as the internet sees it, not the one in your network settings")
	}
	return p.Masked().String(), nil
}

// addAll is have plus each of more that is not in it yet.
func addAll(have []string, more ...string) []string {
	out := slices.Clone(have)
	for _, s := range more {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// exitStrings writes exits as the settings file holds them: a single
// address as an address, a network as a range.
func exitStrings(exits []netip.Prefix) []string { return checks.Pins(exits).Strings() }

// approvedRows is what the settings approve, for a person: the rows of
// "transmog config" and of setup's last screen.
func approvedRows(cfg *config.Config) [][2]string {
	exits, resolvers := "nothing approved yet", "nothing approved yet"
	if len(cfg.Exits) > 0 {
		exits = strings.Join(checks.Pins(cfg.Exits).Strings(), ", ")
	}
	if len(cfg.ApprovedResolvers) > 0 {
		resolvers = strings.Join(checks.Pins(cfg.ApprovedResolvers).Strings(), ", ")
	}
	return [][2]string{{checks.Names["egress-ipv4"], exits}, {checks.Names["dns-resolver"], resolvers}}
}

// list reads a list of strings from the settings.
func list(doc map[string]any, keys ...string) []string {
	var cur any = doc
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	items, _ := cur.([]any)
	var out []string
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// setList writes a list of strings at keys, creating objects on the way.
func setList(doc map[string]any, values []string, keys ...string) {
	m := doc
	for _, k := range keys[:len(keys)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[k] = next
		}
		m = next
	}
	m[keys[len(keys)-1]] = values
}

// writeSettings creates the settings file at path from doc.
func writeSettings(path string, doc map[string]any) error {
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	_, err = replaceSettings(path, out, false)
	return err
}

// replaceSettings writes the settings file, readable by its owner only,
// in one step: a run never reads half a file. With keepOld the file that
// was there stays beside it as .bak, and kept names it.
func replaceSettings(path string, content []byte, keepOld bool) (kept string, err error) {
	// A settings file that is a link (into a dotfiles folder, say) is
	// written where it points, so the link stays a link.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if keepOld {
		// A copy, not a move: the settings file is there at every moment.
		if old, err := os.ReadFile(path); err == nil {
			bak := path + ".bak"
			os.Remove(bak) // so the copy gets the mode below, whatever an older one had
			if err := os.WriteFile(bak, old, 0o600); err != nil {
				return "", err
			}
			kept = bak
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, append(content, '\n'), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return kept, nil
}
