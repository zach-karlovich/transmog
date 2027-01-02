package main

import (
	"bytes"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// The mode is --scope when given; else the router on OpenWrt; else, by the
// settings, the laptop behind a travel router (they name one) or a computer
// judged on its own. This test does not run on a router.
func TestScope(t *testing.T) {
	for _, ok := range []string{"", "computer", "client", "router"} {
		if s, err := parseScope(ok); err != nil || string(s) != ok {
			t.Errorf("parseScope(%q) = %q, %v", ok, s, err)
		}
	}
	if _, err := parseScope("laptop"); err == nil {
		t.Error("an unknown scope must be rejected")
	}
	parse := func(raw string) *config.Config {
		cfg, err := config.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cases := []struct {
		name     string
		override checks.Scope
		settings string
		want     checks.Scope
	}{
		{"no settings: a computer of its own", "", `{}`, checks.ScopeComputer},
		{"an approved exit does not name a router", "", `{"exit_ips": ["203.0.113.7"], "home_ip": "203.0.113.10"}`, checks.ScopeComputer},
		{"router_lan_ip names a router", "", `{"router_lan_ip": "192.168.8.1"}`, checks.ScopeClient},
		{"router_mac names a router", "", `{"router_mac": "aa:bb:cc:dd:ee:ff"}`, checks.ScopeClient},
		{"--scope wins over the settings", checks.ScopeComputer, `{"router_lan_ip": "192.168.8.1"}`, checks.ScopeComputer},
		{"--scope client without a router named", checks.ScopeClient, `{}`, checks.ScopeClient},
		{"--scope router", checks.ScopeRouter, `{}`, checks.ScopeRouter},
	}
	for _, c := range cases {
		got, why := scopeFor(c.override, parse(c.settings))
		if got != c.want || why == "" {
			t.Errorf("%s: got %s (%q), want %s", c.name, got, why, c.want)
		}
	}
}

// After a run the exit code follows the color of the headline, in every
// mode: only green is 0, and amber is not, so that a result that was not
// proven never reads as success in a script.
func TestExitFollowsTheHeadline(t *testing.T) {
	for status, want := range map[checks.Status]int{checks.Pass: 0, checks.Fail: 1, checks.Warn: 3, checks.Skip: 3} {
		if got := exitFor(status); got != want {
			t.Errorf("exitFor(%s) = %d, want %d", status, got, want)
		}
	}
	if exitUsage != 2 {
		t.Error("2 stays \"could not run\"")
	}
}

func TestDispatchExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := dispatch(nil, &out, &errOut); code != exitUsage {
		t.Errorf("no args: %d", code)
	}
	if code := dispatch([]string{"serve", "--listen", "0.0.0.0:8088"}, &out, &errOut); code != exitUsage ||
		!strings.Contains(errOut.String(), "every interface") {
		t.Errorf("serve on a wildcard: %d %q", code, errOut.String())
	}
	errOut.Reset()
	if code := dispatch([]string{"serve", "--listen", "8.8.8.8:8088"}, &out, &errOut); code != exitUsage {
		t.Errorf("serve on a public address: %d", code)
	}
	if code := dispatch([]string{"version"}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), version) {
		t.Errorf("version: %d %q", code, out.String())
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"nas": {"host": "8.8.8.8"}}`), 0o600)
	errOut.Reset()
	if code := dispatch([]string{"run", "--config", bad}, &out, &errOut); code != exitUsage ||
		!strings.Contains(errOut.String(), "not a tailnet address") {
		t.Errorf("bad config: %d %q", code, errOut.String())
	}
}

func TestPlanKillSwitch(t *testing.T) {
	ks := func(iif string) platform.Rule {
		return platform.Rule{Priority: checks.KillSwitchPriority, Action: platform.ActBlackhole, IIF: iif}
	}
	bridges := []string{"br-guest", "br-lan"}

	p := planKillSwitch(true, bridges, platform.Policy{Rules: []platform.Rule{ks("br-lan"), ks("br-old")}})
	if strings.Join(p.add, ",") != "br-guest" || strings.Join(p.keep, ",") != "br-lan" || strings.Join(p.remove, ",") != "br-old" {
		t.Errorf("on: %+v", p)
	}
	p = planKillSwitch(false, bridges, platform.Policy{Rules: []platform.Rule{ks("br-lan"), {Priority: 9920, Action: platform.ActBlackhole, IIF: "br-lan"}}})
	if len(p.add) != 0 || strings.Join(p.remove, ",") != "br-lan" {
		t.Errorf("off must remove only our own rules: %+v", p)
	}
}

// Rules are added before stale ones are removed, so a LAN bridge is never
// without its rule in between. Every addition is tried; a failed one leaves
// the stale rules for the next try. A remove-only plan goes on past a
// failure. A rule already there or already gone (the switch script's
// `transmog killswitch` got there first) is success.
func TestApplyKillSwitchOrder(t *testing.T) {
	denied := errors.New("netlink: permission denied")
	for _, tt := range []struct {
		name        string
		plan        killSwitchPlan
		addErr      map[string]error
		delErr      map[string]error
		want        string // operations attempted, in order
		errs        int    // failures named in the error
		errIncludes string
	}{
		{"add then remove", killSwitchPlan{add: []string{"br-guest", "br-lan"}, remove: []string{"br-old"}}, nil, nil, "+br-guest +br-lan -br-old", 0, ""},
		{"nothing to do", killSwitchPlan{keep: []string{"br-lan"}}, nil, nil, "", 0, ""},
		{"off removes", killSwitchPlan{remove: []string{"br-guest", "br-lan"}}, nil, nil, "-br-guest -br-lan", 0, ""},
		{"first add fails, the second is still tried, nothing removed",
			killSwitchPlan{add: []string{"br-guest", "br-lan"}, remove: []string{"br-old"}}, map[string]error{"br-guest": denied}, nil,
			"+br-guest +br-lan", 1, "br-old until the next try"},
		{"both adds fail, both named",
			killSwitchPlan{add: []string{"br-guest", "br-lan"}}, map[string]error{"br-guest": denied, "br-lan": denied}, nil,
			"+br-guest +br-lan", 2, "br-lan"},
		{"remove fails, the next is still removed",
			killSwitchPlan{remove: []string{"br-guest", "br-lan"}}, nil, map[string]error{"br-guest": denied},
			"-br-guest -br-lan", 1, "remove kill switch for br-guest"},
		{"already there is success",
			killSwitchPlan{add: []string{"br-lan"}, remove: []string{"br-old"}}, map[string]error{"br-lan": syscall.EEXIST}, nil,
			"+br-lan -br-old", 0, ""},
		{"already gone is success",
			killSwitchPlan{remove: []string{"br-lan"}}, nil, map[string]error{"br-lan": syscall.ENOENT},
			"-br-lan", 0, ""},
	} {
		var ops []string
		add := func(b string) error { ops = append(ops, "+"+b); return tt.addErr[b] }
		del := func(b string) error { ops = append(ops, "-"+b); return tt.delErr[b] }
		err := applyKillSwitch(tt.plan, add, del)
		if strings.Join(ops, " ") != tt.want {
			t.Errorf("%s: ops %q, want %q", tt.name, strings.Join(ops, " "), tt.want)
		}
		switch {
		case tt.errs == 0 && err != nil:
			t.Errorf("%s: unexpected error %v", tt.name, err)
		case tt.errs > 0 && err == nil:
			t.Errorf("%s: no error", tt.name)
		case tt.errs > 0:
			if n := strings.Count(err.Error(), "permission denied"); n != tt.errs || !strings.Contains(err.Error(), tt.errIncludes) {
				t.Errorf("%s: error %q, want %d failures naming %q", tt.name, err, tt.errs, tt.errIncludes)
			}
		}
	}
}

// A failed apply is tried again on the next tick until it succeeds, and
// the log says so; a tick with nothing to do does nothing.
func TestKillSwitchWatchRetries(t *testing.T) {
	var logs bytes.Buffer
	calls, failing := 0, true
	enabled, version, changes := true, "v1", 0
	k := &killSwitchWatch{
		reconcile: func(bool) (string, error) {
			calls++
			if failing {
				return "", errors.New("add kill switch for br-lan: netlink: permission denied")
			}
			return "on for br-lan", nil
		},
		enabled:  func() bool { return enabled },
		stamp:    func() string { return version },
		onChange: func() { changes++ },
		logger:   log.New(&logs, "", 0),
	}
	k.start()
	k.step()
	k.step()
	if calls != 3 || !strings.Contains(logs.String(), "kill switch (start): failed, trying again") {
		t.Fatalf("a failed start is retried each tick: %d calls, log %q", calls, logs.String())
	}
	if n := strings.Count(logs.String(), "failed"); n != 1 {
		t.Errorf("an unchanged failure is logged once, not on every tick: %d lines", n)
	}
	failing = false
	k.step()
	if calls != 4 || !strings.Contains(logs.String(), "kill switch on for br-lan (start, after 3 failed attempts)") {
		t.Fatalf("the retry that works says so: %d calls, log %q", calls, logs.String())
	}
	k.step()
	if calls != 4 {
		t.Fatalf("nothing to retry, nothing changed: %d calls", calls)
	}

	// A change that fails to apply is retried, and onChange runs once for
	// the change.
	failing, version = true, "v2"
	k.step()
	k.step()
	failing = false
	k.step()
	k.step()
	if calls != 7 || changes != 1 {
		t.Fatalf("a failed change: %d calls (want 7), %d onChange (want 1)", calls, changes)
	}
	// The kill_switch setting itself, failing and then applied.
	failing, enabled = true, false
	k.step()
	failing = false
	k.step()
	k.step()
	if calls != 9 || k.applied {
		t.Fatalf("a failed setting change: %d calls (want 9), applied %v", calls, k.applied)
	}
}

// Every check the page can show explains itself.
func TestSetupJSONHelpers(t *testing.T) {
	doc := map[string]any{"exit_node": map[string]any{"host": "100.64.0.20", "blocked_ports": []any{22.0, 6443.0}}}
	if str(doc, "exit_node", "host") != "100.64.0.20" || str(doc, "nas", "host") != "" {
		t.Fatal("str")
	}
	set(doc, "100.64.0.30", "nas", "host")
	set(doc, "100.64.0.21", "exit_node", "host")
	if str(doc, "nas", "host") != "100.64.0.30" || str(doc, "exit_node", "host") != "100.64.0.21" {
		t.Fatalf("set: %v", doc)
	}
	// Values setup does not manage survive.
	if ports := doc["exit_node"].(map[string]any)["blocked_ports"].([]any); len(ports) != 2 {
		t.Fatalf("blocked_ports lost: %v", doc)
	}
	if pick("kept", "found") != "kept" || pick("", "found") != "found" {
		t.Fatal("pick")
	}
	// An empty answer leaves the key out, and an object it empties.
	set(doc, "", "nas", "host")
	if _, ok := doc["nas"]; ok {
		t.Fatalf("empty nas kept: %v", doc)
	}
	if plexPort(map[string]any{"nas": map[string]any{"plex_port": 32401.0}}) != 32401 || plexPort(doc) != 32400 {
		t.Fatal("plexPort")
	}
}

// A broken default config never stops a run; one named with --config does.
func TestLoadConfigLenient(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"home_ip": "10.0.0.1"}`), 0o600)
	var said []string
	say := func(s string) { said = append(said, s) }

	cfg, problems, found, ok := loadConfig(bad, false, say)
	if !ok || !found || cfg == nil || len(problems) != 1 || !strings.Contains(problems[0], "home_ip") {
		t.Fatalf("default path: %v %v %v %v", cfg, problems, found, ok)
	}
	if _, _, _, ok := loadConfig(bad, true, say); ok {
		t.Fatal("an explicit --config that does not load must stop the run")
	}
	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, nil, 0o600)
	if cfg, problems, found, ok := loadConfig(empty, true, say); !ok || !found || cfg == nil || problems != nil {
		t.Fatalf("empty file: %v %v %v %v", cfg, problems, found, ok)
	}
	if cfg, _, found, ok := loadConfig(filepath.Join(dir, "absent.json"), false, say); !ok || found || cfg == nil {
		t.Fatal("missing file means defaults")
	}
}

// --keep 0 keeps every run; a negative --keep is a usage error, and
// leaving it out picks the default for the scope.
func TestServeKeepFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	for _, bad := range []string{"-1", "-5"} {
		errOut.Reset()
		if _, code, ok := parseServeFlags([]string{"--keep", bad}, &out, &errOut); ok || code != exitUsage || !strings.Contains(errOut.String(), "--keep") {
			t.Errorf("--keep %s accepted: %d %q", bad, code, errOut.String())
		}
	}
	if o, _, ok := parseServeFlags([]string{"--keep", "0"}, &out, &errOut); !ok || o.keep != 0 {
		t.Errorf("--keep 0: %+v %v", o, ok)
	}
	if o, _, ok := parseServeFlags(nil, &out, &errOut); !ok || o.keep >= 0 {
		t.Errorf("no --keep should leave the scope default: %+v %v", o, ok)
	}
}

// Several runs ending blocked inside one recheck period leave one recheck,
// not one each; a run that is not blocked drops it.
func TestRecheckIsOneTimerHoweverManyRunsBlock(t *testing.T) {
	fired := make(chan struct{}, 8)
	c := recheck{after: 40 * time.Millisecond, run: func() { fired <- struct{}{} }}
	for i := 0; i < 5; i++ {
		c.set(true)
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if n := len(fired); n != 1 {
		t.Fatalf("5 blocked runs armed %d rechecks, want 1", n)
	}
	c.set(true)
	c.set(false) // the uplink answered: nothing left to recheck
	time.Sleep(150 * time.Millisecond)
	if n := len(fired); n != 1 {
		t.Fatalf("a recheck fired after an unblocked run (%d in all)", n)
	}
}
