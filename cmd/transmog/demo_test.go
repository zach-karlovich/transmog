package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// The demo history tells its story: a tunnel drop, a captive portal, speed
// tests on three networks.
func TestDemoHistory(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	h := demoHistory(now, scenarioHome)
	var leak, portal bool
	nets := map[string]bool{}
	for _, r := range h {
		v := r.Verdict()
		leak = leak || v.Status == checks.Fail
		for _, x := range r.Results {
			if x.ID == "captive-portal" && x.Value == "portal: log in" {
				portal = true
			}
			if x.ID == "speed" {
				nets[r.Uplink.Label()] = true
			}
		}
		if r.StartedAt.After(now) {
			t.Fatalf("run in the future: %v", r.StartedAt)
		}
	}
	if len(h) < 80 || !leak || !portal || len(nets) != 3 {
		t.Fatalf("runs %d, leak %v, portal %v, speed networks %v", len(h), leak, portal, nets)
	}
}

// The direct scenario ends with the switch toward the dot; the history
// before it is the home story.
func TestDemoDirectScenario(t *testing.T) {
	h := demoHistory(time.Now(), scenarioDirect)
	if last := h[len(h)-1]; last.ExpectedEgress != "direct" {
		t.Fatalf("last run expects %q, want direct", last.ExpectedEgress)
	}
	if h[0].ExpectedEgress != "home" {
		t.Fatalf("first run expects %q, want home", h[0].ExpectedEgress)
	}
}

// Unconfigured is a router out of the box: no tunnel expected, nothing on
// the tailnet, tunnel checks skipped, the public IP still reported, and a
// couple of router settings that need a look.
func TestDemoUnconfiguredScenario(t *testing.T) {
	h := demoHistory(time.Now(), scenarioUnconfigured)
	last := h[len(h)-1]
	if last.ExpectedEgress != "none" {
		t.Fatalf("expects %q, want none", last.ExpectedEgress)
	}
	b, _ := json.Marshal(h)
	if regexp.MustCompile(`\b100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b`).Match(b) {
		t.Error("an unconfigured router shows a tailnet address")
	}
	got := map[string]checks.Result{}
	for _, r := range last.Results {
		got[r.ID] = r
	}
	if r := got["egress-ipv4"]; r.Status != checks.Pass || r.Value != demoHotel {
		t.Errorf("public IP: %s %q, want pass %s", r.Status, r.Value, demoHotel)
	}
	for _, id := range []string{"lan-leak", "fail-closed", "acl-blocked", "plex-identity", "tailscale-key"} {
		if got[id].Status != checks.Skip {
			t.Errorf("%s: %s, want skip", id, got[id].Status)
		}
	}
	for _, id := range []string{"wifi-security", "wan-identity"} {
		if got[id].Status != checks.Warn {
			t.Errorf("%s: %s, want warn", id, got[id].Status)
		}
	}
	for _, r := range last.Results {
		if strings.HasPrefix(r.ID, "svc-") {
			t.Errorf("unconfigured router has service %s", r.ID)
		}
	}
}

func TestDemoRejectsUnknownScenario(t *testing.T) {
	var out, errb bytes.Buffer
	if code := demoMain([]string{"--scenario", "moon"}, &out, &errb); code != exitUsage {
		t.Fatalf("exit %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errb.String(), "--scenario") {
		t.Errorf("stderr %q does not name the flag", errb.String())
	}
}

// Every address the demo shows is a documentation, private or tailnet
// example: nothing that could be someone's real address.
func TestDemoUsesExampleAddresses(t *testing.T) {
	var b []byte
	for _, sc := range []string{scenarioHome, scenarioDirect, scenarioUnconfigured} {
		j, _ := json.Marshal(demoHistory(time.Now(), sc))
		b = append(b, j...)
	}
	b = append(b, demoConfig...)
	ok := func(a netip.Addr) bool {
		for _, p := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8",
			"192.168.0.0/16", "100.64.0.0/10", "74.63.16.0/20"} {
			if netip.MustParsePrefix(p).Contains(a) {
				return true
			}
		}
		return false
	}
	for _, m := range regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`).FindAllString(string(b), -1) {
		if a, err := netip.ParseAddr(m); err == nil && !ok(a) {
			t.Errorf("demo shows %s, which is not an example address", m)
		}
	}
}
