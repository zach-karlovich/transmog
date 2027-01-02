package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/ui"
)

// What setup can find when it looks at a computer's connection.
var (
	viaTunnel = checks.Route{V4: checks.Hop{State: checks.RouteTunnel, Interface: "utun4"}, V6: checks.Hop{State: checks.RouteNone}}
	viaWiFi   = checks.Route{V4: checks.Hop{State: checks.RouteDirect, Interface: "en0", Link: "wifi"}, V6: checks.Hop{State: checks.RouteNone}}
	viaOdd    = checks.Route{V4: checks.Hop{State: checks.RouteUnknown, Interface: "ppp0"}, V6: checks.Hop{State: checks.RouteNone}}
)

func seenAt(addr string) checks.Seen {
	return checks.Seen{Addr: netip.MustParseAddr(addr), Agree: 3, Asked: 3}
}

// vpnOn is a computer whose traffic goes into a tunnel and comes out at
// 203.0.113.7, with DNS answered from 198.51.100.53.
func vpnOn() agent.ExitNow {
	return agent.ExitNow{Route: viaTunnel, V4: seenAt("203.0.113.7"), Resolvers: []netip.Addr{netip.MustParseAddr("198.51.100.53")}}
}

// vpnOff is the same computer with the VPN off: it leaves through Wi-Fi
// and comes out at its own connection's address.
func vpnOff() agent.ExitNow {
	return agent.ExitNow{Route: viaWiFi, V4: seenAt("198.51.100.24"), Resolvers: []netip.Addr{netip.MustParseAddr("198.51.100.53")}}
}

// home gives the test a home folder and a current folder of its own, and
// returns where the settings file of that home is.
func home(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Chdir(dir)
	return filepath.Join(dir, ".config", "transmog", "config.json")
}

// sees makes setup find each of looks in turn (the last one again after
// that), and returns how often it looked.
func sees(t *testing.T, looks ...agent.ExitNow) *int {
	t.Helper()
	n := 0
	old := lookAtExit
	lookAtExit = func(context.Context, *config.Config) agent.ExitNow {
		now := looks[min(n, len(looks)-1)]
		n++
		return now
	}
	t.Cleanup(func() { lookAtExit = old })
	return &n
}

// person says whether someone is at the keyboard.
func person(t *testing.T, there bool) {
	t.Helper()
	old := atKeyboard
	atKeyboard = func(io.Reader, io.Writer) bool { return there }
	t.Cleanup(func() { atKeyboard = old })
}

// noNetwork replaces the run itself, and returns how often it was started.
func noNetwork(t *testing.T) *[]options {
	t.Helper()
	var runs []options
	old := checkNow
	checkNow = func(opt options, stdout, stderr io.Writer) int {
		runs = append(runs, opt)
		return exitOK
	}
	t.Cleanup(func() { checkNow = old })
	return &runs
}

// setup runs computerSetup on path with answers typed in.
func setup(t *testing.T, path, answers string) (out, errOut string, saved bool, code int) {
	t.Helper()
	var o, e bytes.Buffer
	saved, code = computerSetup(path, bufio.NewReader(strings.NewReader(answers)), &o, &e)
	return o.String(), e.String(), saved, code
}

// settings reads the settings file back as a person would find it.
func settings(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%v:\n%s", err, raw)
	}
	return doc
}

func wantList(t *testing.T, doc map[string]any, want []string, keys ...string) {
	t.Helper()
	if got := list(doc, keys...); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %v, want %v", strings.Join(keys, "."), got, want)
	}
}

// The whole of setup on a computer with its VPN on, as a person sees it:
// two questions, two typed letters, and what was saved.
func TestSetupScreen(t *testing.T) {
	path := home(t)
	sees(t, vpnOn())
	out, errOut, saved, code := setup(t, path, "y\ny\n")
	if !saved || code != exitOK || errOut != "" {
		t.Fatalf("saved %v, exit %d, stderr %q", saved, code, errOut)
	}
	want := `
  Looking at this computer's connection ... done.

  1 of 2  Where should your traffic come out?

          Right now it goes into a tunnel (utun4) and comes out at

              203.0.113.7     3 of 3 services agree

          If the VPN that is on now is the one you use, approve it.

            y  approve it
            e  enter a different address or range
            s  skip for now
            ?  help me decide
          >
  2 of 2  Which DNS resolver should answer?

          Right now your lookups are done by a resolver at

              198.51.100.53

          If that is the one you expect, approve it.

            y  approve it, as 198.51.100.0/24
            e  enter a different address or range
            s  skip for now
            ?  help me decide
          >
  Saved to ~/.config/transmog/config.json

      Public IP       203.0.113.7
      DNS resolver    198.51.100.0/24
`
	// On a terminal the typed answer ends the prompt's line; here nothing
	// is echoed, so the next block follows the prompt directly.
	want = strings.ReplaceAll(want, "          >\n", "          > \n")
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
	fits(t, "setup", out, false)
	doc := settings(t, path)
	wantList(t, doc, []string{"203.0.113.7"}, "exit_ips")
	wantList(t, doc, []string{"198.51.100.0/24"}, "dns", "resolver_cidrs")
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("the settings file is %v, want readable by its owner only", info.Mode().Perm())
	}
	if info, _ := os.Stat(filepath.Dir(path)); info.Mode().Perm() != 0o700 {
		t.Errorf("the settings folder is %v, want 0700", info.Mode().Perm())
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a first setup has nothing to keep a copy of")
	}
	// What was saved loads, and approves what was seen.
	cfg, _, _, err := config.Load(path)
	if err != nil || !checks.Pins(cfg.Exits).Contains(netip.MustParseAddr("203.0.113.7")) ||
		!checks.Pins(cfg.ApprovedResolvers).Contains(netip.MustParseAddr("198.51.100.53")) {
		t.Errorf("the saved settings do not approve what was seen: %v", err)
	}
}

// Nobody should need to know an address to answer. ? explains how to
// decide, approves nothing, and the question is asked again; the word help
// does the same. Every state of both questions offers it.
func TestSetupExplainsHowToDecide(t *testing.T) {
	path := home(t)
	sees(t, vpnOn())
	out, _, saved, _ := setup(t, path, "?\ns\nhelp\ns\n")
	if saved {
		t.Fatalf("? and s approve nothing, but something was saved:\n%s", out)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a settings file was written")
	}
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{
		"Answer y if the VPN or exit node that is on right now is the one you use.",
		"You do not need to recognize the number: with an exit node at home it is your home's own address.",
		"Answer s if you are not sure. Nothing is approved",
		"Once one is approved, transmog warns when another answers",
		"transmog sees the resolver the way the internet does, at its public address, and says what that address shows.",
		"This computer's own address: this computer does the lookups itself.",
		`When the address changes, "transmog run" shows the new one beside the approved one and setup asks again.`,
		`the best headline is "Protected, with warnings"`,
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("the help lacks %q:\n%s", want, out)
		}
	}
	// After the help the options are listed again, so the answer is in view.
	if n := strings.Count(out, "            y  approve it\n"); n != 2 {
		t.Errorf("question 1 lists its options %d times, want 2 (before and after the help):\n%s", n, out)
	}
	fits(t, "setup with help", out, false)

	for name, now := range map[string]agent.ExitNow{
		"the VPN is on":     vpnOn(),
		"the VPN is off":    vpnOff(),
		"an unknown route":  {Route: viaOdd, V4: seenAt("198.51.100.24")},
		"services disagree": {Route: viaTunnel, V4: checks.Seen{Asked: 3, Reason: "the services disagree"}},
		"nothing learned":   {},
	} {
		sees(t, now)
		out, _, saved, _ := setup(t, home(t), "?\ns\n?\ns\n")
		if n := strings.Count(out, "            ?  help me decide\n"); n != 4 || saved {
			t.Errorf("%s: ? is listed %d times, want 4 (each question, before and after its help); saved %v:\n%s", name, n, saved, out)
		}
		fits(t, "setup with help, "+name, out, false)
	}
}

// What a person knows is which VPN they turned on. When the tunnel is
// Tailscale's, the question says so, and a resolver at the exit's own
// address is explained instead of left as a bare number.
func TestSetupNamesWhatItCan(t *testing.T) {
	now := vpnOn()
	now.Route.V4.Software = "Tailscale"
	now.Resolvers = []netip.Addr{now.V4.Addr}
	sees(t, now)
	out, _, _, _ := setup(t, home(t), "s\ns\n")
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{
		"Right now it goes into Tailscale (utun4) and comes out at",
		"If that is the exit node you use, approve it.",
		// The words beside the address are the explanation: no sentence
		// repeats them, and an address approved as itself needs no "as".
		"203.0.113.7 the same address as your exit y approve it e enter",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}
	fits(t, "setup on Tailscale", out, false)

	// With the VPN off that address is this network's own, and nothing is
	// said about an exit.
	off := vpnOff()
	off.Resolvers = []netip.Addr{off.V4.Addr}
	sees(t, off)
	out, _, _, _ = setup(t, home(t), "s\ns\n")
	if strings.Contains(out, "exit's own network") || strings.Contains(out, "same address as your exit") {
		t.Errorf("no tunnel, so no exit to speak of:\n%s", out)
	}
}

// A computer with no VPN of its own is a case, not a mistake: a server at
// home, say, whose owner wants its resolver watched. Setup does not talk to
// it about a VPN it does not have, and says what the resolver's address
// shows: the computer's own IPv6 address means it does its own lookups.
func TestSetupOnAComputerThatDoesItsOwnLookups(t *testing.T) {
	wired := checks.Route{
		V4: checks.Hop{State: checks.RouteDirect, Interface: "eth0", Link: "ethernet"},
		V6: checks.Hop{State: checks.RouteDirect, Interface: "eth0", Link: "ethernet"},
	}
	own := netip.MustParseAddr("2001:db8:1:2::7")
	now := agent.ExitNow{Route: wired, V4: seenAt("198.51.100.24"), V6: checks.Seen{Addr: own, Agree: 2, Asked: 2}, Resolvers: []netip.Addr{own}}
	path := home(t)
	sees(t, now)
	out, _, saved, _ := setup(t, path, "s\ny\n")
	for _, want := range []string{
		"            s  skip: no VPN on this computer, or not now\n",
		// The words beside the address say it; no sentence follows. It is
		// approved as its own network, not as a range that holds others.
		"              2001:db8:1:2::7     this computer's own address\n" +
			"\n" +
			"            y  approve it, as 2001:db8:1:2::/64\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks:\n%s\ngot:\n%s", want, out)
		}
	}
	if strings.Contains(out, "while it is on") {
		t.Errorf("a resolver on this computer is the same one with a VPN on or off:\n%s", out)
	}
	if !saved {
		t.Fatalf("not saved:\n%s", out)
	}
	wantList(t, settings(t, path), []string{"2001:db8:1:2::/64"}, "dns", "resolver_cidrs")
	fits(t, "setup without a VPN", out, false)

	// The same resolver on another machine of this network: the same public
	// IPv4 address, approved alone, or an IPv6 address next to this
	// computer's, approved as that network.
	for addr, want := range map[string][2]string{
		"198.51.100.24":    {"the same public address as this computer", "198.51.100.24/32"},
		"2001:db8:1:2::53": {"on this computer's own network", "2001:db8:1:2::/64"},
	} {
		now.Resolvers = []netip.Addr{netip.MustParseAddr(addr)}
		path = home(t)
		sees(t, now)
		out, _, _, _ = setup(t, path, "s\ny\n")
		if !strings.Contains(out, want[0]) || strings.Contains(out, "while it is on") {
			t.Errorf("%s should read %q and nothing about a VPN:\n%s", addr, want[0], out)
		}
		wantList(t, settings(t, path), []string{want[1]}, "dns", "resolver_cidrs")
	}

	// A resolver elsewhere gets no such words, keeps the caution, and is
	// approved as the range a DNS service answers from.
	now.Resolvers = []netip.Addr{netip.MustParseAddr("2001:db8:9::53")}
	path = home(t)
	sees(t, now)
	out, _, _, _ = setup(t, path, "s\ny\n")
	if strings.Contains(out, "this computer's own") || strings.Contains(out, "same public address") || !strings.Contains(out, "while it is on") {
		t.Errorf("a resolver outside this network is not called this network's:\n%s", out)
	}
	wantList(t, settings(t, path), []string{"2001:db8:9::/48"}, "dns", "resolver_cidrs")
}

// A resolver that uses IPv4 and IPv6 is seen at an address of each, and
// which one a lookup shows can differ from run to run. Setup shows both
// and approves both, so the next run does not find half of it unapproved.
func TestSetupApprovesEveryAddressOfTheResolver(t *testing.T) {
	now := vpnOn()
	now.Resolvers = []netip.Addr{netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("2001:db8:53::1")}
	path := home(t)
	sees(t, now)
	out, _, saved, _ := setup(t, path, "s\ny\n")
	for _, want := range []string{
		"          Right now your lookups are done by a resolver that uses IPv4 and\n" +
			"          IPv6, at\n",
		"              198.51.100.53 \n",
		"              2001:db8:53::1\n",
		"            y  approve it, as 198.51.100.0/24 and 2001:db8:53::/48\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks:\n%s\ngot:\n%s", want, out)
		}
	}
	if !saved {
		t.Fatalf("not saved:\n%s", out)
	}
	wantList(t, settings(t, path), []string{"198.51.100.0/24", "2001:db8:53::/48"}, "dns", "resolver_cidrs")

	// With one of them approved already, only the other is offered.
	sees(t, now)
	path = home(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"dns":{"resolver_cidrs":["198.51.100.0/24"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, _, _ = setup(t, path, "s\ny\n")
	if !strings.Contains(out, "y  approve it too, as 2001:db8:53::/48\n") {
		t.Errorf("only the address not yet approved is offered:\n%s", out)
	}
	wantList(t, settings(t, path), []string{"198.51.100.0/24", "2001:db8:53::/48"}, "dns", "resolver_cidrs")
}

// Color makes a question easier to follow, and carries no meaning: with it
// switched on, every word, mark and space is where it was. So the screen
// reads the same in a pipe, a log or a terminal with NO_COLOR set. What
// gets color: the question, the address, the letters to type.
func TestColorAddsNothingButColor(t *testing.T) {
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	colored := func(t *testing.T, on bool) {
		old := styleFor
		styleFor = func(io.Writer) ui.Style { return ui.StyleOf(ui.Term{Color: on}) }
		t.Cleanup(func() { styleFor = old })
	}
	screens := map[string]func() string{
		"setup": func() string {
			sees(t, vpnOn())
			out, _, _, _ := setup(t, home(t), "?\ny\n?\ny\n")
			return out
		},
		"welcome": func() string {
			var out bytes.Buffer
			welcome(bufio.NewReader(strings.NewReader("n\n")), &out)
			return out.String()
		},
		"help":               func() string { out, _, _ := helpFor(t, checks.ScopeComputer, "help"); return out },
		"help run":           func() string { out, _, _ := helpFor(t, checks.ScopeComputer, "help", "run"); return out },
		"help setup":         func() string { out, _, _ := helpFor(t, checks.ScopeComputer, "help", "setup"); return out },
		"help exit-unpinned": func() string { out, _, _ := helpFor(t, checks.ScopeComputer, "help", "exit-unpinned"); return out },
		"config": func() string {
			home(t)
			var out, errOut bytes.Buffer
			configMain(nil, &out, &errOut)
			return out.String()
		},
	}
	for name, screen := range screens {
		colored(t, false)
		plain := screen()
		colored(t, true)
		painted := screen()
		if ansi.MatchString(plain) {
			t.Errorf("%s: color codes without color:\n%q", name, plain)
		}
		if !ansi.MatchString(painted) {
			t.Errorf("%s: no color with color on", name)
		}
		if got := ansi.ReplaceAllString(painted, ""); got != plain {
			t.Errorf("%s: color changed the text.\nwith color, codes removed:\n%s\nwithout:\n%s", name, got, plain)
		}
	}
	// The letters to type are what stands out in a question.
	colored(t, true)
	sees(t, vpnOn())
	out, _, _, _ := setup(t, home(t), "s\ns\n")
	for _, want := range []string{"\x1b[36my\x1b[0m  approve it", "\x1b[1m203.0.113.7\x1b[0m", "\x1b[1mWhere should your traffic come out?\x1b[0m"} {
		if !strings.Contains(out, want) {
			t.Errorf("the colored screen lacks %q:\n%q", want, out)
		}
	}
}

// The rule that keeps "Protected" honest: while traffic is not going into
// a tunnel, the address it comes out at is the person's own connection,
// and setup must not offer it for approval. Approving it would make every
// later run call that connection the VPN.
func TestSetupNeverOffersAnAddressWithoutATunnel(t *testing.T) {
	for name, now := range map[string]agent.ExitNow{
		"the VPN is off":      vpnOff(),
		"an unknown route":    {Route: viaOdd, V4: seenAt("198.51.100.24"), Resolvers: []netip.Addr{netip.MustParseAddr("198.51.100.53")}},
		"no route":            {Route: checks.Route{V4: checks.Hop{State: checks.RouteNone}, V6: checks.Hop{State: checks.RouteNone}}},
		"a split route":       {Route: checks.Route{V4: checks.Hop{State: checks.RouteSplit, Interface: "utun4", Also: "en0"}}, V4: seenAt("198.51.100.24")},
		"services disagree":   {Route: viaTunnel, V4: checks.Seen{Asked: 3, Reason: "the services disagree"}},
		"nothing was learned": {},
	} {
		path := home(t)
		sees(t, now)
		// "y" and "o" are typed anyway, at both questions where the second
		// has no resolver to offer; then the input ends.
		answers := "y\no\nyes\n\ns\ns\n"
		if len(now.Resolvers) > 0 {
			answers = "y\no\nyes\n\ns\ns\n"
		}
		out, _, saved, code := setup(t, path, answers)
		if saved || code != exitOK {
			t.Errorf("%s: saved %v, exit %d", name, saved, code)
		}
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%s: a settings file was written:\n%s", name, out)
		}
		first, _, _ := strings.Cut(out, "2 of 2")
		if strings.Contains(first, "  y  ") || strings.Contains(first, "  o  ") || strings.Contains(first, "approve this") {
			t.Errorf("%s: question 1 offers to approve an address:\n%s", name, first)
		}
		if !strings.Contains(first, "Type one of the letters above, then Enter.") {
			t.Errorf("%s: a typed y should be turned down:\n%s", name, first)
		}
		if !strings.Contains(out, "Nothing was changed.") {
			t.Errorf("%s: setup should say that nothing was changed:\n%s", name, out)
		}
	}
}

// What a person sees with the VPN off, and that they can still turn it on
// and look again, or type the VPN's address themselves.
func TestSetupWithTheVPNOff(t *testing.T) {
	path := home(t)
	looked := sees(t, vpnOff(), vpnOn())
	out, _, saved, _ := setup(t, path, "r\ny\ns\n")
	for _, want := range []string{
		"          Right now your traffic does not go into a tunnel. It leaves\n" +
			"          through Wi-Fi (en0) and comes out at 198.51.100.24, most likely\n" +
			"          this network's own address.\n",
		"            r  my VPN is on now: look again\n",
		"            e  enter the VPN's address myself\n",
		"            s  skip: no VPN on this computer, or not now\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks:\n%s\ngot:\n%s", want, out)
		}
	}
	if !saved || *looked != 2 {
		t.Fatalf("saved %v after %d looks", saved, *looked)
	}
	wantList(t, settings(t, path), []string{"203.0.113.7"}, "exit_ips")

	// Typing the address: what cannot be an exit is turned down with the
	// reason, and asked again.
	path = home(t)
	sees(t, vpnOff())
	out, _, saved, _ = setup(t, path, "e\n10.20.0.5\nvpn.example.com\n203.0.113.0/8\n203.0.113.0/24\ns\n")
	if !saved {
		t.Fatalf("not saved:\n%s", out)
	}
	for _, want := range []string{
		`"10.20.0.5" cannot be used: it must be a public address`,
		`"vpn.example.com" cannot be used: it must be an IP address or a range`,
		`"203.0.113.0/8" cannot be used: it must be /16 or narrower`,
	} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}
	wantList(t, settings(t, path), []string{"203.0.113.0/24"}, "exit_ips")
	// The resolver seen without a tunnel can be approved, with a caution:
	// people who rely on filtered DNS and no VPN need that.
	if !strings.Contains(strings.Join(strings.Fields(out), " "), "If you use a VPN, a different resolver may answer while it is on.") {
		t.Errorf("the resolver question should caution that the VPN is off:\n%s", out)
	}
}

// Run again, setup shows what is approved and changes only what is changed.
func TestSetupAgain(t *testing.T) {
	before := `{
  "dns": {
    "expect_filtered": true,
    "resolver_cidrs": [
      "198.51.100.0/24"
    ]
  },
  "exit_ips": [
    "203.0.113.7"
  ],
  "expected_egress": "home"
}
`
	write := func(t *testing.T) string {
		path := home(t)
		os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	moved := vpnOn()
	moved.V4 = seenAt("203.0.113.99")

	t.Run("nothing new: nothing is written", func(t *testing.T) {
		path := write(t)
		sees(t, vpnOn())
		out, _, saved, code := setup(t, path, "s\ns\n")
		if saved || code != exitOK || !strings.Contains(out, "Nothing was changed.") {
			t.Errorf("saved %v, exit %d:\n%s", saved, code, out)
		}
		for _, want := range []string{"Approved now: 203.0.113.7\n", "Approved now: 198.51.100.0/24\n", "That is already approved."} {
			if !strings.Contains(out, want) {
				t.Errorf("the screen lacks %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "  y  ") {
			t.Errorf("there is nothing to approve, so no y:\n%s", out)
		}
		if raw, _ := os.ReadFile(path); string(raw) != before {
			t.Errorf("the file changed:\n%s", raw)
		}
	})
	t.Run("the VPN moved: approve the new address too", func(t *testing.T) {
		path := write(t)
		sees(t, moved)
		out, _, saved, _ := setup(t, path, "y\ns\n")
		if !saved {
			t.Fatalf("not saved:\n%s", out)
		}
		doc := settings(t, path)
		wantList(t, doc, []string{"203.0.113.7", "203.0.113.99"}, "exit_ips")
		wantList(t, doc, []string{"198.51.100.0/24"}, "dns", "resolver_cidrs")
		// What setup does not ask about is kept as it was.
		if doc["expected_egress"] != "home" || doc["dns"].(map[string]any)["expect_filtered"] != true {
			t.Errorf("other settings were lost: %v", doc)
		}
		if raw, _ := os.ReadFile(path + ".bak"); string(raw) != before {
			t.Errorf("the settings as they were should be kept beside the new ones, got:\n%s", raw)
		}
		if !strings.Contains(out, "The settings as they were are in ~/.config/transmog/config.json.bak") {
			t.Errorf("setup should say where the old settings are:\n%s", out)
		}
	})
	t.Run("a new VPN: approve only the new address", func(t *testing.T) {
		path := write(t)
		sees(t, moved)
		out, _, _, _ := setup(t, path, "o\ns\n")
		if !strings.Contains(out, "o  approve only it: drop 203.0.113.7") {
			t.Errorf("the screen should say what o drops:\n%s", out)
		}
		wantList(t, settings(t, path), []string{"203.0.113.99"}, "exit_ips")
	})
	t.Run("a second resolver", func(t *testing.T) {
		path := write(t)
		now := vpnOn()
		now.Resolvers = []netip.Addr{netip.MustParseAddr("2001:db8:53::1")}
		sees(t, now)
		setup(t, path, "s\ny\n")
		wantList(t, settings(t, path), []string{"198.51.100.0/24", "2001:db8:53::/48"}, "dns", "resolver_cidrs")
	})
	t.Run("a resolver typed in must be a public address", func(t *testing.T) {
		path := write(t)
		sees(t, vpnOn())
		out, _, _, _ := setup(t, path, "s\ne\n192.168.50.1\n203.0.113.53\n")
		if !strings.Contains(strings.Join(strings.Fields(out), " "), `"192.168.50.1" cannot be used: it must be a public address`) {
			t.Errorf("a private resolver address should be turned down:\n%s", out)
		}
		wantList(t, settings(t, path), []string{"198.51.100.0/24", "203.0.113.53/32"}, "dns", "resolver_cidrs")
	})
}

// IPv6 is offered only when it goes into a tunnel too, and as its network:
// an IPv6 address changes within its network from day to day.
func TestSetupIPv6(t *testing.T) {
	both := vpnOn()
	both.Route.V6 = checks.Hop{State: checks.RouteTunnel, Interface: "utun4"}
	both.V6 = checks.Seen{Addr: netip.MustParseAddr("2001:db8:1:2::7"), Agree: 2, Asked: 3}
	path := home(t)
	sees(t, both)
	out, _, _, _ := setup(t, path, "y\ns\n")
	wantList(t, settings(t, path), []string{"203.0.113.7", "2001:db8:1:2::/64"}, "exit_ips")
	for _, want := range []string{"2001:db8:1:2::7     IPv6, 2 of 3 agree", "is the one you use, approve them.", "y approve them", "approves that network: 2001:db8:1:2::/64."} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}

	// IPv6 that goes around the tunnel is never offered: approving it
	// would approve the leak.
	around := both
	around.Route.V6 = checks.Hop{State: checks.RouteDirect, Interface: "en0", Link: "wifi"}
	path = home(t)
	sees(t, around)
	out, _, _, _ = setup(t, path, "y\ns\n")
	wantList(t, settings(t, path), []string{"203.0.113.7"}, "exit_ips")
	if strings.Contains(out, "2001:db8") {
		t.Errorf("IPv6 outside the tunnel was shown for approval:\n%s", out)
	}
}

// Settings that setup cannot read are left alone, with the reason.
func TestSetupLeavesABrokenFileAlone(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":       `{"exit_ips": [`,
		"does not load":  `{"exit_ips": ["10.20.0.5"]}`,
		"misspelled key": `{"exit_ip": ["203.0.113.7"]}`,
	} {
		path := home(t)
		os.MkdirAll(filepath.Dir(path), 0o700)
		os.WriteFile(path, []byte(content), 0o600)
		looked := sees(t, vpnOn())
		out, errOut, saved, code := setup(t, path, "y\ny\n")
		if saved || code != exitUsage || *looked != 0 || out != "" || !strings.Contains(errOut, "~/.config/transmog/config.json") {
			t.Errorf("%s: saved %v, exit %d, looked %d times, stdout %q, stderr %q", name, saved, code, *looked, out, errOut)
		}
		if raw, _ := os.ReadFile(path); string(raw) != content {
			t.Errorf("%s: the file was changed", name)
		}
	}
}

// `transmog setup` asks only a person, and only where it applies.
func TestSetupCommand(t *testing.T) {
	path := home(t)
	looked := sees(t, vpnOn())
	runs := noNetwork(t)

	// Not a terminal: no question, nothing contacted, nothing written.
	person(t, false)
	var out, errOut bytes.Buffer
	if code := setupMain(nil, strings.NewReader("y\ny\n"), &out, &errOut); code != exitUsage || out.Len() != 0 || *looked != 0 ||
		!strings.Contains(errOut.String(), "needs a person at a terminal") {
		t.Errorf("without a terminal: exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("without a terminal a settings file was written")
	}

	// A person: two answers, then a run with the new settings.
	person(t, true)
	out.Reset()
	errOut.Reset()
	if code := setupMain(nil, strings.NewReader("y\ny\n"), &out, &errOut); code != exitOK || errOut.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if len(*runs) != 1 || (*runs)[0].configPath != path || !strings.HasSuffix(out.String(), "\n  Checking again with these settings ...\n") {
		t.Errorf("setup should end by checking with the file it wrote: %v\n%s", *runs, out.String())
	}

	// Nothing changed: no run.
	if code := setupMain(nil, strings.NewReader("s\ns\n"), &out, &errOut); code != exitOK || len(*runs) != 1 {
		t.Errorf("setup that changed nothing: exit %d, %d runs", code, len(*runs))
	}

	// Settings that name a travel router belong to the router's setup.
	os.WriteFile(path, []byte(`{"router_lan_ip": "192.168.8.1"}`), 0o600)
	errOut.Reset()
	if code := setupMain(nil, strings.NewReader("y\ny\n"), &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "name a travel router") {
		t.Errorf("settings that name a router: exit %d, stderr %q", code, errOut.String())
	}
}

// The first run on a computer offers setup once, to a person, before
// anything is sent over the network.
func TestFirstRun(t *testing.T) {
	welcomeText := `
  Welcome to transmog.

  It checks that this computer's traffic really leaves through your VPN or
  exit node. Setup is two questions, and you do not need to know any
  addresses: it shows what it sees, and you say yes or no.

  To look, it asks a few public services where your traffic comes from.
  "transmog help privacy" lists them.

  Set up now?
    y  yes
    n  not now: check anyway, and do not ask again
  > `

	t.Run("not now", func(t *testing.T) {
		path := home(t)
		person(t, true)
		looked := sees(t, vpnOn())
		runs := noNetwork(t)
		var out, errOut bytes.Buffer
		if code := runMain(nil, strings.NewReader("n\n"), &out, &errOut); code != exitOK || errOut.Len() != 0 {
			t.Fatalf("exit %d, stderr %q", code, errOut.String())
		}
		if out.String() != welcomeText {
			t.Errorf("got:\n%s\nwant:\n%s", out.String(), welcomeText)
		}
		fits(t, "the welcome", out.String(), true)
		if *looked != 0 {
			t.Error("\"not now\" must not start setup")
		}
		// The answer is remembered as a settings file with nothing approved.
		if raw, err := os.ReadFile(path); err != nil || strings.TrimSpace(string(raw)) != "{}" {
			t.Errorf("the settings file should be {}: %q %v", raw, err)
		}
		if len(*runs) != 1 {
			t.Fatalf("the run should go on: %d runs", len(*runs))
		}
		// So the second run asks nothing.
		out.Reset()
		if runMain(nil, strings.NewReader(""), &out, &errOut); out.Len() != 0 || len(*runs) != 2 {
			t.Errorf("the second run asked again:\n%s", out.String())
		}
	})
	t.Run("yes", func(t *testing.T) {
		path := home(t)
		person(t, true)
		sees(t, vpnOn())
		runs := noNetwork(t)
		var out, errOut bytes.Buffer
		if code := runMain(nil, strings.NewReader("y\ny\ny\n"), &out, &errOut); code != exitOK || errOut.Len() != 0 {
			t.Fatalf("exit %d, stderr %q", code, errOut.String())
		}
		wantList(t, settings(t, path), []string{"203.0.113.7"}, "exit_ips")
		if len(*runs) != 1 || !strings.HasSuffix(out.String(), "\n  Checking with these settings ...\n") {
			t.Errorf("setup should be followed by the run:\n%s", out.String())
		}
	})
	t.Run("yes, then skip both: asked once all the same", func(t *testing.T) {
		path := home(t)
		person(t, true)
		sees(t, vpnOff())
		runs := noNetwork(t)
		var out, errOut bytes.Buffer
		runMain(nil, strings.NewReader("y\ns\ns\n"), &out, &errOut)
		if raw, err := os.ReadFile(path); err != nil || strings.TrimSpace(string(raw)) != "{}" || len(*runs) != 1 {
			t.Errorf("the settings file should be {}: %q %v, %d runs", raw, err, len(*runs))
		}
	})
	t.Run("an answer that is neither is asked again", func(t *testing.T) {
		var out bytes.Buffer
		if yes, answered := welcome(bufio.NewReader(strings.NewReader("\nmaybe\nY\n")), &out); !yes || !answered || strings.Count(out.String(), "Type y or n, then Enter.") != 2 {
			t.Errorf("got:\n%s", out.String())
		}
	})
	t.Run("the end of input is no answer: nothing is checked and nothing is written", func(t *testing.T) {
		path := home(t)
		person(t, true)
		runs := noNetwork(t)
		var out, errOut bytes.Buffer
		if code := runMain(nil, strings.NewReader(""), &out, &errOut); code != exitUsage || len(*runs) != 0 || fileExists(path) {
			t.Errorf("exit %d, %d runs, settings file there: %v\n%s", code, len(*runs), fileExists(path), out.String())
		}
		if !strings.Contains(out.String(), "nothing was checked and nothing was saved") {
			t.Errorf("it does not say what happened:\n%s", out.String())
		}
	})
	t.Run("never to a script", func(t *testing.T) {
		// Each of these must go straight to the run: no question, no file.
		cases := map[string]struct {
			args   []string
			person bool
			before func(path string)
		}{
			"the output is not a terminal":          {nil, false, nil},
			"--json":                                {[]string{"--json"}, true, nil},
			"-q":                                    {[]string{"-q"}, true, nil},
			"--quiet":                               {[]string{"--quiet"}, true, nil},
			"a settings file named with --config":   {[]string{"--config", "other.json"}, true, nil},
			"behind a travel router":                {[]string{"--scope", "client"}, true, nil},
			"judged as the router":                  {[]string{"--scope", "router"}, true, nil},
			"a settings file in the current folder": {nil, true, func(string) { os.WriteFile("config.local.json", []byte("{}"), 0o600) }},
		}
		for name, c := range cases {
			path := home(t)
			if c.before != nil {
				c.before(path)
			}
			person(t, c.person)
			looked := sees(t, vpnOn())
			runs := noNetwork(t)
			var out, errOut bytes.Buffer
			code := runMain(c.args, strings.NewReader("y\ny\ny\n"), &out, &errOut)
			if code != exitOK || out.Len() != 0 || *looked != 0 || len(*runs) != 1 {
				t.Errorf("%s: exit %d, %d looks, %d runs, stdout:\n%s", name, code, *looked, len(*runs), out.String())
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("%s: a settings file was written", name)
			}
		}
	})
	t.Run("the real test for a person turns a pipe down", func(t *testing.T) {
		if atKeyboard(strings.NewReader("y\n"), &bytes.Buffer{}) {
			t.Error("a reader and a buffer are not a terminal")
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Skip(err)
		}
		defer r.Close()
		defer w.Close()
		if atKeyboard(r, w) {
			t.Error("a pipe is not a terminal")
		}
	})
}

// A run names the settings file it read when it is not the person's own.
func TestSettingsNote(t *testing.T) {
	own := home(t)
	if got := settingsNote(own, true); got != "" {
		t.Errorf("the person's own file needs no note, got %q", got)
	}
	if got := settingsNote("config.local.json", true); got != "settings: config.local.json" {
		t.Errorf("got %q", got)
	}
	if got := settingsNote("config.local.json", false); got != "" {
		t.Errorf("a file that was not found was not read, got %q", got)
	}
}

// The line shown while checks run names rows as the screen does.
func TestProgressLine(t *testing.T) {
	p := &progress{rowNames: true, total: 8, pending: []string{"egress-udp", "clock"}}
	if got, want := p.message(), "Checking · 6 of 8 done · waiting on Public IP for UDP, Clock"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	p = &progress{total: 11, pending: []string{"acl-blocked", "speed"}}
	if got, want := p.message(), "running checks · 9/11 done · waiting on acl-blocked, speed"; got != want {
		t.Errorf("the router's line changed: got %q, want %q", got, want)
	}
}

// `transmog config` says what the settings approve, in the screen's words,
// and contacts nothing.
func TestConfigCommand(t *testing.T) {
	show := func(t *testing.T, args ...string) (string, string, int) {
		var out, errOut bytes.Buffer
		code := configMain(args, &out, &errOut)
		return out.String(), errOut.String(), code
	}
	path := home(t)
	out, errOut, code := show(t)
	want := `
  Settings file    ~/.config/transmog/config.json (not created yet)

  Public IP        nothing approved yet
  DNS resolver     nothing approved yet
  Ad blocking      not checked

  "transmog setup" creates the file: two questions, about a minute. "transmog
  help settings" explains every line of it.
`
	if code != exitOK || errOut != "" || out != want {
		t.Errorf("no settings yet: exit %d, stderr %q, got:\n%s\nwant:\n%s", code, errOut, out, want)
	}

	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path, []byte(`{"exit_ips": ["203.0.113.7"], "dns": {"resolver_cidrs": ["198.51.100.0/24"]}}`), 0o600)
	out, _, _ = show(t)
	want = `
  Settings file    ~/.config/transmog/config.json

  Public IP        203.0.113.7       where your traffic should come out
  DNS resolver     198.51.100.0/24   who should answer DNS
  Ad blocking      not checked

  Change the first two with "transmog setup". "transmog help settings"
  explains every line of the file.
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}

	os.WriteFile(path, []byte(`{"exit_ips": ["203.0.113.7", "203.0.113.64/26", "2001:db8:1::/48"], "expected_egress": "home", "dns": {"expect_filtered": true}}`), 0o600)
	out, _, _ = show(t)
	for _, want := range []string{"203.0.113.7, 203.0.113.64/26, 2001:db8:1::/48", "Ad blocking      checked", `Tunnel           must be up (expected_egress is "home")`} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}
	fits(t, "config", out, true)

	// Settings that name a travel router are shown as the router's.
	os.WriteFile(path, []byte(`{"router_lan_ip": "192.168.8.1", "home_ip": "203.0.113.10", "exit_node": {"host": "100.64.0.1"}}`), 0o600)
	out, _, _ = show(t)
	for _, want := range []string{"Home IP          203.0.113.10", "Exit node        100.64.0.1", "Home server      not set", "Travel router    192.168.8.1", "name a travel router"} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}

	// Settings that do not load: say what is wrong, and exit 2.
	os.WriteFile(path, []byte(`{"exit_ips": ["10.20.0.5"]}`), 0o600)
	out, errOut, code = show(t)
	if code != exitUsage || out != "" || !strings.Contains(errOut, "~/.config/transmog/config.json does not load") || !strings.Contains(errOut, "exit_ips") {
		t.Errorf("broken settings: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// On a computer of its own the status page is not built yet, and serve
// says so instead of starting something half right. Settings that do not
// load never stop serve, as before.
func TestServeDeclinesOnAComputer(t *testing.T) {
	home(t)
	var out, errOut bytes.Buffer
	if code := serveMain(nil, &out, &errOut); code != exitUsage || out.Len() != 0 || !strings.Contains(errOut.String(), "v0.5.0") ||
		strings.Contains(errOut.String(), "not found") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	errOut.Reset()
	if code := serveMain([]string{"--scope", "computer"}, &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "v0.5.0") {
		t.Errorf("--scope computer: exit %d, stderr %q", code, errOut.String())
	}
}

// Whatever can be saved as settings loads again: the two lists setup
// writes take the forms it writes them in.
func TestSetupWritesWhatLoads(t *testing.T) {
	if got := addAll([]string{"203.0.113.7"}, "203.0.113.7", "203.0.113.8"); !reflect.DeepEqual(got, []string{"203.0.113.7", "203.0.113.8"}) {
		t.Errorf("addAll: %v", got)
	}
	for in, want := range map[string]string{"203.0.113.7": "203.0.113.7", "203.0.113.9/24": "203.0.113.0/24", "2001:db8:1::7": "2001:db8:1::7"} {
		got, err := exitEntry(in)
		if err != nil || got != want {
			t.Errorf("exitEntry(%q) = %q, %v; want %q", in, got, err, want)
		}
		if _, err := config.Parse([]byte(`{"exit_ips": ["` + got + `"]}`)); err != nil {
			t.Errorf("%q does not load as an exit: %v", got, err)
		}
	}
	for in, want := range map[string]string{"203.0.113.53": "203.0.113.53/32", "203.0.113.53/24": "203.0.113.0/24", "2001:db8:53::1": "2001:db8:53::1/128"} {
		got, err := resolverEntry(in)
		if err != nil || got != want {
			t.Errorf("resolverEntry(%q) = %q, %v; want %q", in, got, err, want)
		}
		if _, err := config.Parse([]byte(`{"dns": {"resolver_cidrs": ["` + got + `"]}}`)); err != nil {
			t.Errorf("%q does not load as a resolver: %v", got, err)
		}
	}
	for _, bad := range []string{"", "resolver.example.com", "192.168.50.1", "100.64.0.1", "127.0.0.1"} {
		if _, err := resolverEntry(bad); err == nil {
			t.Errorf("resolverEntry(%q) should be turned down", bad)
		}
	}
	// A file that cannot be written is reported, not half written.
	dir := t.TempDir()
	blocked := filepath.Join(dir, "file")
	os.WriteFile(blocked, nil, 0o600)
	if err := writeSettings(filepath.Join(blocked, "config.json"), map[string]any{}); err == nil || errors.Is(err, os.ErrExist) && false {
		t.Error("writing under a file should fail")
	}
}

// On a computer the settings say which mode this is and what was approved.
// A settings file that does not load, or a named one that is not there,
// gives no result: judged with none, a laptop whose file says "a tunnel
// must be up" would read "no tunnel expected". Nothing is contacted (the
// check below would need the network to get any further), and -q is told
// as well.
func TestRunStopsOnSettingsItCannotUse(t *testing.T) {
	broken := map[string]string{
		"a misspelled key":       `{"expected_egress": "home", "exit_ips": ["203.0.113.7"], "exit_ip": "203.0.113.7"}`,
		"an address refused":     `{"exit_ips": ["10.20.0.5"]}`,
		"a router named, a typo": `{"router_lan_ip": "192.168.8.1", "home_ipp": "203.0.113.7"}`,
		"not JSON":               `{"exit_ips": [`,
	}
	for name, content := range broken {
		for _, quiet := range []bool{false, true} {
			path := home(t)
			os.MkdirAll(filepath.Dir(path), 0o700)
			os.WriteFile(path, []byte(content), 0o600)
			var out, errOut bytes.Buffer
			code := check(options{configPath: path, quiet: quiet}, &out, &errOut)
			if code != exitUsage || out.Len() != 0 {
				t.Errorf("%s (quiet %v): exit %d, stdout %q; want exit %d and no result", name, quiet, code, out.String(), exitUsage)
			}
			if said := errOut.String(); !strings.Contains(said, "~/.config/transmog/config.json does not load") || !strings.Contains(said, "transmog help settings") {
				t.Errorf("%s (quiet %v): it does not say what is wrong and where to look:\n%s", name, quiet, said)
			}
		}
	}

	// A file named with --config that is not there.
	home(t)
	var out, errOut bytes.Buffer
	missing := filepath.Join(t.TempDir(), "typo.json")
	if code := check(options{configPath: missing, explicitConfig: true, quiet: true}, &out, &errOut); code != exitUsage || out.Len() != 0 ||
		!strings.Contains(errOut.String(), "does not exist") {
		t.Errorf("a named file that is not there: exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

// Setup never writes over settings it has not seen, keeps a linked
// settings file a link, and leaves the settings in place at every moment:
// the old ones are copied aside, not moved.
func TestSetupWritesCarefully(t *testing.T) {
	t.Run("a settings file it cannot read is not treated as absent", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can read every file")
		}
		path := home(t)
		os.MkdirAll(filepath.Dir(path), 0o700)
		os.WriteFile(path, []byte(`{"exit_ips": ["203.0.113.7"]}`), 0o000)
		looked := sees(t, vpnOn())
		_, errOut, saved, code := setup(t, path, "y\ny\n")
		if saved || code != exitUsage || *looked != 0 || !strings.Contains(errOut, "cannot read ~/.config/transmog/config.json") {
			t.Errorf("saved %v, exit %d, looked %d times, stderr %q", saved, code, *looked, errOut)
		}
		os.Chmod(path, 0o600)
		if raw, _ := os.ReadFile(path); string(raw) != `{"exit_ips": ["203.0.113.7"]}` {
			t.Errorf("the file was changed: %s", raw)
		}
	})
	t.Run("a linked settings file stays a link", func(t *testing.T) {
		path := home(t)
		real := filepath.Join(t.TempDir(), "dotfiles", "transmog.json")
		os.MkdirAll(filepath.Dir(real), 0o700)
		os.WriteFile(real, []byte(`{"expected_egress": "home"}`), 0o600)
		os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.Symlink(real, path); err != nil {
			t.Skip("no symbolic links here:", err)
		}
		sees(t, vpnOn())
		if _, errOut, saved, code := setup(t, path, "y\ny\n"); !saved || code != exitOK {
			t.Fatalf("saved %v, exit %d, stderr %q", saved, code, errOut)
		}
		if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link was replaced by a file: %v %v", fi, err)
		}
		doc := settings(t, real)
		wantList(t, doc, []string{"203.0.113.7"}, "exit_ips")
		if doc["expected_egress"] != "home" {
			t.Errorf("a setting was dropped: %v", doc)
		}
	})
	t.Run("the old settings are copied aside, readable by their owner only", func(t *testing.T) {
		path := home(t)
		os.MkdirAll(filepath.Dir(path), 0o700)
		old := `{"exit_ips": ["203.0.113.99"]}`
		os.WriteFile(path, []byte(old), 0o644)
		os.WriteFile(path+".bak", []byte("an older copy"), 0o644)
		sees(t, vpnOn())
		if _, errOut, saved, code := setup(t, path, "o\ns\n"); !saved || code != exitOK {
			t.Fatalf("saved %v, exit %d, stderr %q", saved, code, errOut)
		}
		if raw, _ := os.ReadFile(path + ".bak"); string(raw) != old {
			t.Errorf("config.json.bak holds %q, want the settings as they were", raw)
		}
		for _, f := range []string{path, path + ".bak"} {
			if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s: mode %v, want 0600 (%v)", filepath.Base(f), fi.Mode().Perm(), err)
			}
		}
		wantList(t, settings(t, path), []string{"203.0.113.7"}, "exit_ips")
	})
}
