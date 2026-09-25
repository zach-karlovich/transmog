package main

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// The demo history tells its story: a tunnel drop, a captive portal, speed
// tests on three networks.
func TestDemoHistory(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	h := demoHistory(now)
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

// Every address the demo shows is a documentation, private or tailnet
// example: nothing that could be someone's real address.
func TestDemoUsesExampleAddresses(t *testing.T) {
	b, _ := json.Marshal(demoHistory(time.Now()))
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
