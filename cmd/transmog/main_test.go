package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestDetectScopeOverride(t *testing.T) {
	if s, err := detectScope("router"); err != nil || s != checks.ScopeRouter {
		t.Fatalf("got %v %v", s, err)
	}
	if _, err := detectScope("laptop"); err == nil {
		t.Fatal("invalid scope must be rejected")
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
// without its rule in between; a failed addition leaves the old rules.
func TestApplyKillSwitchOrder(t *testing.T) {
	for _, tt := range []struct {
		name    string
		plan    killSwitchPlan
		failAdd string
		want    string
		err     bool
	}{
		{"add then remove", killSwitchPlan{add: []string{"br-guest", "br-lan"}, remove: []string{"br-old"}}, "", "+br-guest +br-lan -br-old", false},
		{"nothing to do", killSwitchPlan{keep: []string{"br-lan"}}, "", "", false},
		{"off removes", killSwitchPlan{remove: []string{"br-guest", "br-lan"}}, "", "-br-guest -br-lan", false},
		{"add fails, nothing removed", killSwitchPlan{add: []string{"br-guest", "br-lan"}, remove: []string{"br-old"}}, "br-guest", "", true},
		{"second add fails, nothing removed", killSwitchPlan{add: []string{"br-guest", "br-lan"}, remove: []string{"br-old"}}, "br-lan", "+br-guest", true},
	} {
		var ops []string
		add := func(b string) error {
			if b == tt.failAdd {
				return errors.New("netlink: permission denied")
			}
			ops = append(ops, "+"+b)
			return nil
		}
		del := func(b string) error { ops = append(ops, "-"+b); return nil }
		err := applyKillSwitch(tt.plan, add, del)
		if (err != nil) != tt.err || strings.Join(ops, " ") != tt.want {
			t.Errorf("%s: ops %q err %v, want %q", tt.name, strings.Join(ops, " "), err, tt.want)
		}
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

	cfg, problems, ok := loadConfig(bad, false, say)
	if !ok || cfg == nil || len(problems) != 1 || !strings.Contains(problems[0], "home_ip") {
		t.Fatalf("default path: %v %v %v", cfg, problems, ok)
	}
	if _, _, ok := loadConfig(bad, true, say); ok {
		t.Fatal("an explicit --config that does not load must stop the run")
	}
	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, nil, 0o600)
	if cfg, problems, ok := loadConfig(empty, true, say); !ok || cfg == nil || problems != nil {
		t.Fatalf("empty file: %v %v %v", cfg, problems, ok)
	}
	if cfg, _, ok := loadConfig(filepath.Join(dir, "absent.json"), false, say); !ok || cfg == nil {
		t.Fatal("missing file means defaults")
	}
}

// config.local.json: it must use the installed config, not defaults.
func TestPickConfigPath(t *testing.T) {
	has := func(paths ...string) func(string) bool {
		return func(p string) bool {
			for _, x := range paths {
				if x == p {
					return true
				}
			}
			return false
		}
	}
	cases := []struct {
		name   string
		exists func(string) bool
		want   string
	}{
		{"laptop checkout", has(localConfig), localConfig},
		{"router over ssh", has(installedConfig), installedConfig},
		{"both: the local file wins", has(localConfig, installedConfig), localConfig},
		{"neither: local, so the not-found note names it", has(), localConfig},
	}
	for _, c := range cases {
		if got := pickConfigPath(c.exists); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}
