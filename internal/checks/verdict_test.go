package checks

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// homeEgress is egress-ipv4 proving traffic exits at home.
var homeEgress = Result{ID: "egress-ipv4", Status: Pass, Value: "203.0.113.10", Expected: "home 203.0.113.10"}

func TestVerdict(t *testing.T) {
	cases := []struct {
		name    string
		expect  string
		results []Result
		off     bool
		status  Status
		title   string
		ids     string
	}{
		{"all pass", "home", []Result{homeEgress, {ID: "b", Status: Skip}}, false, Pass, TitleProtected, ""},
		{"warnings", "home", []Result{homeEgress, {ID: "b", Status: Warn}}, false, Warn, TitleWarnings, "b"},
		{"failure wins", "home", []Result{{ID: "a", Status: Fail}, {ID: "b", Status: Warn}}, true, Fail, TitleFailing, "a"},
		{"off router", "home", []Result{homeEgress, {ID: "b", Status: Warn}}, true, Warn, TitleOffRouter, "b"},
		{"off router, clean", "home", []Result{homeEgress}, true, Warn, TitleOffRouter, ""},
		// The headline is about protection: a slow link is marked in the speed block only.
		{"slow link", "home", []Result{homeEgress, {ID: SpeedID, Status: Warn}}, false, Pass, TitleProtected, ""},
		{"too slow to stream", "home", []Result{homeEgress, {ID: SpeedID, Status: Fail}}, false, Pass, TitleProtected, ""},
		{"slow link and a real warning", "home", []Result{homeEgress, {ID: SpeedID, Status: Warn}, {ID: "b", Status: Warn}}, false, Warn, TitleWarnings, "b"},
		// Protected needs egress proven at home.
		{"no egress result", "home", []Result{{ID: "a", Status: Pass}}, false, Warn, TitleUnproven, ""},
		{"egress undetermined", "home", []Result{{ID: "egress-ipv4", Status: Warn, Value: "undetermined"}}, false, Warn, TitleUnproven, "egress-ipv4"},
		{"home_ip unset", "home", []Result{{ID: "egress-ipv4", Status: Warn, Value: "203.0.113.10", Expected: ExpectHomeIPUnset}}, false, Warn, TitleNoHomeIP, "egress-ipv4"},
		{"home IP changed, exit node proven", "home", []Result{{ID: "egress-ipv4", Status: Warn, Fix: &Fix{Key: "home_ip", Value: "203.0.113.11"}}}, false, Warn, TitleWarnings, "egress-ipv4"},
		{"old report without a profile", "", []Result{homeEgress}, false, Warn, TitleNoProfile, ""},
		// No tunnel: the security settings decide the status, never Protected.
		{"none, clean", "none", []Result{{ID: "egress-ipv4", Status: Pass}, {ID: "wifi-security", Status: Pass}}, false, Pass, TitleNoTunnel, ""},
		{"none, a setting warns", "none", []Result{{ID: "wifi-security", Status: Warn}}, false, Warn, TitleNoTunnel, "wifi-security"},
		{"none, a setting fails", "none", []Result{{ID: "wan-exposure", Status: Fail}, {ID: "b", Status: Warn}}, false, Fail, TitleNoTunnel, "wan-exposure,b"},
		{"none, portal first", "none", []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}, false, Warn, TitlePortal, "captive-portal"},
	}
	for _, c := range cases {
		v := Report{ExpectedEgress: c.expect, Results: c.results, OffRouter: c.off}.Verdict()
		if v.Status != c.status || v.Title != c.title || strings.Join(v.IDs, ",") != c.ids {
			t.Errorf("%s: got %+v", c.name, v)
		}
		if v.Sentence == "" {
			t.Errorf("%s: no sentence", c.name)
		}
		if v.Code == "" || v.Code != verdictCodes[v.Title] {
			t.Errorf("%s: code %q for %q", c.name, v.Code, v.Title)
		}
	}
}

// pinnedHeadlines is every headline with its code: the router's fourteen,
// then the six that only a computer judged on its own has.
func pinnedHeadlines() []struct{ code, title string } {
	return []struct{ code, title string }{
		{"leak", "Leak: traffic is leaving outside the tunnel"},
		{"portal", "Not protected yet: captive portal"},
		{"offline", "No internet on the uplink"},
		{"tunnel-no-internet", "No internet through the tunnel"},
		{"no-tunnel", "No tunnel: traffic exits directly"},
		{"other-vpn", "Not verified: another VPN is in use"},
		{"direct", "Not protected: direct mode"},
		{"failing", "Not fully protected"},
		{"off-router", "Not on the travel router"},
		{"no-profile", "Not verified: traffic mode not set"},
		{"no-home-ip", "Not verified: home IP not set"},
		{"unproven", "Not verified: public IP not proven"},
		{"warnings", "Protected, with warnings"},
		{"protected", "Protected"},
		// Computer mode (verdict_computer.go).
		{"route-unknown", "Not verified: cannot tell whether the default route is a tunnel"},
		{"no-tunnel-here", "No tunnel on this computer's default route"},
		{"untunneled", "Not protected: default route is not tunneled"},
		{"exit-unapproved", "Not protected: exit is not an address you approved"},
		{"ipv6-unapproved", "Not protected: IPv6 exits at an address you did not approve"},
		{"exit-unpinned", "Not verified: no exit address approved yet"},
	}
}

// The headlines and their codes are pinned. The page and the journal
// compare the titles, scripts match the codes, and work on other platforms
// must not change what the router says by accident. A difference here is a
// decision: update the list and say so in the CHANGELOG. A code that has
// been released keeps its meaning.
func TestHeadlinesArePinned(t *testing.T) {
	pinned := pinnedHeadlines()
	if len(verdictCodes) != len(pinned) {
		t.Errorf("%d headlines have a code, %d are pinned", len(verdictCodes), len(pinned))
	}
	seen := map[string]bool{}
	for _, p := range pinned {
		if got := verdictCodes[p.title]; got != p.code {
			t.Errorf("%q: code %q, pinned %q", p.title, got, p.code)
		}
		if seen[p.code] {
			t.Errorf("code %q names two headlines", p.code)
		}
		seen[p.code] = true
	}
	// Every Title constant in verdict.go and verdict_computer.go has a code.
	// The constants are read from the source, so a headline added later
	// cannot be forgotten here: without a code it would reach scripts as an
	// empty string.
	titles := titleConstants(t)
	if len(titles) != len(pinned) {
		t.Errorf("%s declare %d Title constants, %d are pinned", strings.Join(headlineSources, " and "), len(titles), len(pinned))
	}
	for name, title := range titles {
		if verdictCodes[title] == "" {
			t.Errorf("%s (%q) has no code in verdictCodes", name, title)
		}
	}
}

// Headlines is the list that help and the docs are written from. Each
// pinned headline is in it exactly once, under its own code, and nothing
// else is: a headline left out would have no help page, and one listed
// twice or under another code would send people to the wrong one.
func TestHeadlinesListsEachPinnedHeadlineOnce(t *testing.T) {
	listed := map[struct{ code, title string }]int{}
	for _, h := range Headlines() {
		listed[struct{ code, title string }{h.Code, h.Title}]++
	}
	for _, p := range pinnedHeadlines() {
		if n := listed[p]; n != 1 {
			t.Errorf("%q (%s) is listed %d times, want once", p.title, p.code, n)
		}
		delete(listed, p)
	}
	for h, n := range listed {
		t.Errorf("Headlines lists %q (%s) %d times, and it is not pinned", h.title, h.code, n)
	}
}

// headlineSources are the files that declare headlines: the router's, and
// the ones only a computer has.
var headlineSources = []string{"verdict.go", "verdict_computer.go"}

// titleConstants reads the Title... string constants from the files in
// headlineSources.
func titleConstants(t *testing.T) map[string]string {
	t.Helper()
	titles := map[string]string{}
	for _, source := range headlineSources {
		file, err := parser.ParseFile(token.NewFileSet(), source, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, name := range spec.Names {
				if !strings.HasPrefix(name.Name, "Title") || i >= len(spec.Values) {
					continue
				}
				lit, ok := spec.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Errorf("%s is not a plain string constant", name.Name)
					continue
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Errorf("%s: %v", name.Name, err)
				}
				titles[name.Name] = value
				found++
			}
			return true
		})
		if found == 0 {
			t.Fatalf("no Title constants found in %s", source)
		}
	}
	return titles
}

// Health problems (a service down, the NAS asleep) are listed apart and
// never change the headline; a protection problem still does.
func TestVerdictHealth(t *testing.T) {
	down := Result{ID: "svc-hass", Status: Fail, Impact: Health}
	slow := Result{ID: "dns-reliability", Status: Warn, Impact: Health}
	v := Report{ExpectedEgress: "home", Results: []Result{homeEgress, down, slow}}.Verdict()
	if v.Status != Pass || v.Title != TitleProtected || strings.Join(v.Health, ",") != "svc-hass,dns-reliability" {
		t.Fatalf("health only: %+v", v)
	}
	if !strings.Contains(v.Sentence, "not a protection problem: svc-hass, dns-reliability") {
		t.Errorf("sentence: %q", v.Sentence)
	}
	v = Report{ExpectedEgress: "home", Results: []Result{{ID: "lan-leak", Status: Pass}, {ID: "wan-exposure", Status: Fail, Impact: Protection}, down}}.Verdict()
	if v.Status != Fail || strings.Join(v.IDs, ",") != "wan-exposure" || strings.Join(v.Health, ",") != "svc-hass" {
		t.Fatalf("protection and health: %+v", v)
	}
}

// Direct mode never reads as protected, however clean the run.
func TestVerdictDirect(t *testing.T) {
	directEgress := Result{ID: "egress-ipv4", Status: Warn, Detail: "direct egress: traffic is not tunneled"}
	homeIP := Result{ID: "egress-ipv4", Status: Warn, Detail: "egress is the home IP but direct was expected"}
	cases := []struct {
		name    string
		expect  string
		results []Result
		off     bool
		status  Status
		title   string
		ids     string
	}{
		{"clean", "direct", []Result{directEgress, {ID: "a", Status: Pass}}, false, Warn, TitleDirect, ""},
		{"a real warning", "direct", []Result{directEgress, {ID: "b", Status: Warn}}, false, Warn, TitleDirect, "b"},
		{"still going home", "direct", []Result{homeIP}, false, Warn, TitleDirect, "egress-ipv4"},
		{"failure", "direct", []Result{directEgress, {ID: "c", Status: Fail}}, false, Fail, TitleDirect, "c"},
		{"portal first", "direct", []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}, false, Warn, TitlePortal, "captive-portal"},
		{"off router", "direct", []Result{directEgress}, true, Warn, TitleOffRouter, ""},
		{"home egress warning is not by design", "home", []Result{directEgress}, false, Warn, TitleUnproven, "egress-ipv4"},
		{"unset", "unset", []Result{{ID: "egress-ipv4", Status: Warn}}, false, Warn, TitleNoProfile, "egress-ipv4"},
	}
	for _, c := range cases {
		v := Report{ExpectedEgress: c.expect, Results: c.results, OffRouter: c.off}.Verdict()
		if v.Status != c.status || v.Title != c.title || strings.Join(v.IDs, ",") != c.ids {
			t.Errorf("%s: got %+v", c.name, v)
		}
	}
}

// The sentence copy the page used to build, now from Go.
func TestVerdictSentences(t *testing.T) {
	cases := []struct {
		name   string
		r      Report
		has    string
		hasnot string
	}{
		{"protected lists what passed", Report{Scope: ScopeRouter, ExpectedEgress: "home", Results: []Result{homeEgress, {ID: "lan-leak", Status: Pass}, {ID: "dns-sinkhole", Status: Pass}}},
			"The router's traffic exits at home, no LAN traffic was seen leaving outside the tunnel and ads are blocked.", ""},
		{"protected on a laptop names the laptop", Report{Scope: ScopeClient, ExpectedEgress: "home", Results: []Result{homeEgress, {ID: "dns-sinkhole", Status: Pass}}},
			"This device's traffic exits at home and ads are blocked.", "router's"},
		{"failing names the checks, not their values", Report{ExpectedEgress: "home", Results: []Result{{ID: "egress-ipv4", Status: Fail, Value: "198.51.100.4"}}},
			"Failing: egress-ipv4.", "198.51.100.4"},
		{"switch toward the dot", Report{ExpectedEgress: "direct", ExpectedSource: "router: no exit node set, switch off"},
			"The side switch is toward the dot", ""},
		{"no exit node on GL", Report{ExpectedEgress: "direct", ExpectedSource: "router: no exit node set"},
			"No exit node is set", ""},
		{"tailscale off in GL, tunnel configured", Report{ExpectedEgress: "direct", ExpectedSource: "router: tailscale disabled, tunnel configured, switch off"},
			"Tailscale is turned off in the router's settings", "side switch"},
		{"tailscaled stopped, tunnel configured", Report{ExpectedEgress: "direct", ExpectedSource: "router: tailscale stopped, tunnel configured"},
			"Tailscale is not connected on the router", "No exit node"},
		{"portal with the switch", Report{ExpectedEgress: "home", ExpectedSource: "router: exit node 100.64.0.20, switch on",
			Results: []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}}, "Flip the switch toward the dot", ""},
		{"portal without a switch", Report{ExpectedEgress: "none", ExpectedSource: "auto: no tunnel found",
			Results: []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}}, "Open any http:// page", "switch"},
		{"no tunnel", Report{ExpectedEgress: "none", Scope: ScopeRouter, Results: []Result{{ID: "wifi-security", Status: Pass}}},
			"No tunnel is set up", "Protected"},
		{"home_ip unset", Report{ExpectedEgress: "home", Results: []Result{{ID: "egress-ipv4", Status: Warn, Expected: ExpectHomeIPUnset}}},
			"home IP (home_ip) is not set", ""},
	}
	// Titles use the page's words; the key stays in the sentence.
	for _, title := range []string{TitleNoProfile, TitleNoHomeIP, TitleUnproven} {
		if strings.Contains(title, "_") {
			t.Errorf("config key in a headline: %q", title)
		}
	}
	for _, c := range cases {
		s := c.r.Verdict().Sentence
		if !strings.Contains(s, c.has) || (c.hasnot != "" && strings.Contains(s, c.hasnot)) {
			t.Errorf("%s: %q", c.name, s)
		}
	}
}

func TestPosture(t *testing.T) {
	cases := []struct {
		name    string
		scope   Scope
		results []Result
		status  Status
		title   string
		ids     string
	}{
		{"none ran", ScopeRouter, []Result{{ID: "wifi-security", Status: Skip}, homeEgress}, Skip, "Router security: not checked", ""},
		{"clean", ScopeRouter, []Result{{ID: "wifi-security", Status: Pass}, {ID: "wan-exposure", Status: Pass}}, Pass, "Router security: no issues", ""},
		{"two issues", ScopeRouter, []Result{{ID: "wifi-security", Status: Warn}, {ID: "wan-exposure", Status: Fail}, {ID: "acl-blocked", Status: Fail}},
			Fail, "Router security: 2 issues", "wifi-security,wan-exposure"},
		{"laptop", ScopeClient, []Result{{ID: "on-router", Status: Warn}, {ID: "dns-path", Status: Pass}}, Warn, "Network security: 1 issue", "on-router"},
	}
	for _, c := range cases {
		p := Report{Scope: c.scope, Results: c.results}.Posture()
		if p.Status != c.status || p.Title != c.title || strings.Join(p.IDs, ",") != c.ids {
			t.Errorf("%s: got %+v", c.name, p)
		}
	}
}

// Every report as JSON carries its verdict and posture; reports written
// before the router rename still read.
func TestReportJSON(t *testing.T) {
	r := Report{Tool: "transmog", ExpectedEgress: "home", OffRouter: true, Results: []Result{homeEgress, {ID: "on-router", Status: Warn}}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	v, _ := doc["verdict"].(map[string]any)
	p, _ := doc["posture"].(map[string]any)
	if v["title"] != TitleOffRouter || v["sentence"] == "" || p["title"] == nil || doc["off_router"] != true {
		t.Fatalf("got %s", b)
	}
	// For scripts: the schema number comes first, and the headline has a
	// code to match instead of its wording.
	if doc["schema"] != float64(ReportSchema) || !strings.HasPrefix(string(b), `{"schema":1,`) || v["code"] != "off-router" {
		t.Fatalf("schema or verdict code: %s", b)
	}

	old := `{"tool":"transmog","expected_egress":"home","off_beryl":true,"results":[{"id":"on-beryl","status":"warn"}]}`
	var back Report
	if err := json.Unmarshal([]byte(old), &back); err != nil {
		t.Fatal(err)
	}
	if !back.OffRouter || back.Results[0].ID != "on-router" {
		t.Fatalf("old keys not read: %+v", back)
	}
	// Round trip: the computed fields are not read back as results.
	if err := json.Unmarshal(b, &back); err != nil || len(back.Results) != 2 || !back.OffRouter {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}
