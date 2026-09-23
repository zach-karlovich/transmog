package main

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
)

func TestExpectedProfilePrecedence(t *testing.T) {
	cfg := &config.Config{Profile: config.ProfileHome}
	tests := []struct {
		name   string
		cfg    *config.Config
		flag   string
		want   config.Profile
		source string
	}{
		{"flag wins over config", cfg, "direct", config.ProfileDirect, "flag"},
		{"config when no flag", cfg, "", config.ProfileHome, "config"},
		{"unset", &config.Config{}, "", config.ProfileUnset, "unset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expectedProfile(tt.cfg, tt.flag)
			if err != nil || got.Profile != tt.want || got.Source != tt.source {
				t.Fatalf("got %+v %v", got, err)
			}
		})
	}
	if _, err := expectedProfile(cfg, "mullvad"); err == nil {
		t.Fatal("unknown --expect must be rejected")
	}
}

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
	if code := dispatch([]string{"serve"}, &out, &errOut); code != exitUsage {
		t.Errorf("serve in v0: %d", code)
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

func TestACLTargets(t *testing.T) {
	cfg := &config.Config{
		NAS:        config.NAS{Addr: netip.MustParseAddr("100.64.0.10"), BlockedPorts: []int{22, 445}},
		ExitNode:   config.ExitNode{Addr: netip.MustParseAddr("100.64.0.20"), BlockedPorts: []int{22}},
		ACLBlocked: []netip.AddrPort{netip.MustParseAddrPort("100.64.0.30:80")},
	}
	var got []string
	for _, t := range aclTargets(cfg) {
		got = append(got, t.String())
	}
	want := "100.64.0.10:22 100.64.0.10:445 100.64.0.20:22 100.64.0.30:80"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
	if len(aclTargets(&config.Config{})) != 0 {
		t.Fatal("no config, no targets")
	}
}
