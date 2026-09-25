package serve

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPeerAddrTrustsOnlyTheRoutersOwnProxy(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.8.1"), Port: 8088}
	req := func(remote, real string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if real != "" {
			r.Header.Set("X-Real-IP", real)
		}
		return r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, local))
	}
	cases := []struct{ remote, real, want string }{
		{"192.168.8.1:51000", "192.168.8.23", "192.168.8.23"}, // nginx on the router, for http://transmog/
		{"127.0.0.1:51000", "192.168.8.23", "192.168.8.23"},
		{"192.168.8.23:51000", "10.9.9.9", "192.168.8.23"}, // a LAN device cannot claim another address
		{"192.168.8.1:51000", "not an ip", "192.168.8.1"},
		{"192.168.8.23:51000", "", "192.168.8.23"},
	}
	for _, c := range cases {
		if got := peerAddr(req(c.remote, c.real)); got != c.want {
			t.Errorf("%s with X-Real-IP %q: got %s, want %s", c.remote, c.real, got, c.want)
		}
	}
}

func TestIntentBoxPublishesChangesOnly(t *testing.T) {
	hub := NewHub()
	events, cancel, _ := hub.Subscribe()
	defer cancel()
	b := NewIntentBox(hub)
	now := t0
	b.now = func() time.Time { return now }

	if b.Get() != nil {
		t.Fatal("intent must be unknown before the first reading")
	}
	var nilBox *IntentBox
	if nilBox.Get() != nil {
		t.Fatal("a nil box (off the router) has no intent")
	}

	b.Set(Intent{Profile: "home", Switch: "home"})
	now = now.Add(time.Minute)
	b.Set(Intent{Profile: "home", Switch: "home"}) // unchanged: no event
	b.Set(Intent{Profile: "home", Switch: "direct", Moving: "direct"})
	now = now.Add(time.Minute)
	b.Set(Intent{Profile: "direct", Switch: "direct"})

	var got []Intent
	for len(events) > 0 {
		ev := <-events
		if ev.Name != "intent" {
			t.Fatalf("event %q", ev.Name)
		}
		var in Intent
		if err := json.Unmarshal(ev.Data, &in); err != nil {
			t.Fatal(err)
		}
		got = append(got, in)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 events (first, switch moved, GL caught up), got %+v", got)
	}
	if !got[0].Since.Equal(t0) || !got[1].Since.Equal(t0.Add(time.Minute)) || !got[2].Since.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("Since must mark each change: %+v", got)
	}
	if cur := b.Get(); cur.Profile != "direct" || cur.Moving != "" {
		t.Errorf("current intent %+v", cur)
	}
}
