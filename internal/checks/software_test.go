package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// An address in the range Tailscale numbers its devices from.
var onTailscale6 = tailscaleRange.Addr().Next()

// On a Mac every VPN's interface is called utun and a number, which tells
// a person nothing. Tailscale's is told by its own address, and named, so
// the screen says something they know. The name is a label: no verdict
// reads it.
func TestTunnelIsNamedWhenItsAddressSaysWhose(t *testing.T) {
	into := routed(onTunnel, onTunnel, noAddr)

	r := ReadRoute(into, held("en0", onWiFi, "utun4", onTunnel, "utun4", onTailscale6), kindOf)
	if r.V4.State != RouteTunnel || r.V4.Software != "Tailscale" || r.V4.Via() != "a tunnel (utun4, Tailscale)" {
		t.Errorf("Tailscale's tunnel in use: %+v reads %q", r.V4, r.V4.Via())
	}

	// Another VPN's tunnel stays as the system names it.
	r = ReadRoute(into, held("en0", onWiFi, "utun4", onTunnel), kindOf)
	if r.V4.Software != "" || r.V4.Via() != "a tunnel (utun4)" {
		t.Errorf("a tunnel with no telling address: %+v reads %q", r.V4, r.V4.Via())
	}

	// The address must be on the interface the route leaves by.
	r = ReadRoute(into, held("en0", onWiFi, "utun4", onTunnel, "utun6", onTailscale6), kindOf)
	if r.V4.Software != "" {
		t.Errorf("utun4 is named after an address that utun6 holds: %+v", r.V4)
	}
	if r.IdleSoftware["utun6"] != "Tailscale" {
		t.Errorf("the idle tunnel is Tailscale's, and is not named: %+v", r)
	}

	// Only a tunnel is named: a real network that holds such an address is
	// still Wi-Fi.
	r = ReadRoute(routed(onWiFi, onWiFi, noAddr), held("en0", onWiFi, "en0", onTailscale6), kindOf)
	if r.V4.Software != "" || r.V4.Via() != "Wi-Fi (en0)" {
		t.Errorf("a real network: %+v reads %q", r.V4, r.V4.Via())
	}

	// On Linux the interface's name says it already.
	if got := (Hop{State: RouteTunnel, Interface: "tailscale0", Software: "Tailscale"}).Via(); got != "a tunnel (tailscale0)" {
		t.Errorf("tailscale0 reads %q", got)
	}

	// A report read back from JSON names it the same way.
	r = ReadRoute(routed(onWiFi, onWiFi, noAddr), held("en0", onWiFi, "utun4", onTunnel, "utun4", onTailscale6), kindOf)
	raw, err := json.Marshal(r)
	var back Route
	if err == nil {
		err = json.Unmarshal(raw, &back)
	}
	if err != nil || !reflect.DeepEqual(back, r) || back.IdleNote() != r.IdleNote() {
		t.Errorf("the route changed on its way through JSON (%v):\n%+v\n%+v", err, r, back)
	}
}

// A tunnel that is up but not in use is said in the words a person has for
// it. With Tailscale that is "no exit node is in use".
func TestIdleNote(t *testing.T) {
	tailscale := map[string]string{"utun4": "Tailscale", "tailscale0": "Tailscale"}
	for _, tt := range []struct {
		route Route
		want  string
	}{
		{Route{}, ""},
		{Route{Idle: []string{"utun4"}}, "A tunnel is up (utun4), but the default route does not use it."},
		{Route{Idle: []string{"utun4"}, IdleSoftware: tailscale},
			"Tailscale is up (utun4), but no exit node is in use, so it is not carrying your traffic to the internet."},
		{Route{Idle: []string{"tailscale0"}, IdleSoftware: tailscale},
			"Tailscale is up (tailscale0), but no exit node is in use, so it is not carrying your traffic to the internet."},
		{Route{Idle: []string{"utun4", "utun6"}, IdleSoftware: tailscale},
			"A tunnel is up (Tailscale's utun4, utun6), but the default route does not use it."},
	} {
		if got := tt.route.IdleNote(); got != tt.want {
			t.Errorf("%+v:\ngot  %q\nwant %q", tt.route, got, tt.want)
		}
	}
}

// What a service did not answer is said in plain words: "timed out", not
// the library's "context deadline exceeded (Client.Timeout exceeded while
// awaiting headers)".
func TestATimeoutIsSaidPlainly(t *testing.T) {
	client := NewHTTPClient("tcp4", 50*time.Millisecond)
	obs := observeOne(context.Background(), client, serve(t, "op", hang()), false, time.Now)
	if obs.Err == nil || shortErr(obs.Err) != "timed out" {
		t.Errorf("a service that never answers: %q (from %v), want \"timed out\"", shortErr(obs.Err), obs.Err)
	}
	if got := shortErr(fmt.Errorf("ask: %w", context.DeadlineExceeded)); got != "timed out" {
		t.Errorf("a deadline: %q", got)
	}
	// Anything else keeps its last, most specific part.
	if got := shortErr(errors.New("dial tcp 203.0.113.7:443: connect: connection refused")); got != "connection refused" {
		t.Errorf("a refusal: %q", got)
	}
}
