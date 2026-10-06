package checks

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestLeakWatch(t *testing.T) {
	t0 := time.Date(2026, 9, 25, 21, 30, 0, 0, time.UTC)
	n := leakNetwork()
	lans, wan := LANInterfaces(n), WANAddrs(n)
	sample := func(w *LeakWatch, at time.Duration, direct bool, flows ...platform.Flow) []string {
		return w.Sample(LeakSample{Flows: append([]platform.Flow{tsFlow}, flows...), LANs: lans, WAN: wan, Pause: map[bool]string{true: PauseDirect}[direct], At: t0.Add(at)})
	}
	check := func(w *LeakWatch) Outcome {
		return LeakWatchCheck{Watch: w, Now: func() time.Time { return t0.Add(time.Hour) }}.Run(context.Background())
	}

	// Clean: tunneled flows only.
	w := &LeakWatch{}
	tun := flow(lanHost, farHost, 443, lanHost, 1)
	sample(w, 0, false, tun)
	tun.Packets = 5
	sample(w, 10*time.Second, false, tun)
	if o := check(w); o.Status != Pass || o.Value != "0 leaks in 1 samples" {
		t.Fatalf("clean: %+v", o)
	}

	// A leak during a Tailscale restart: reported once in the journal, and
	// by the check until the next window.
	leak := flow(lanHost, farHost, 443, wanIP, 1)
	sample(w, 20*time.Second, false)
	if fresh := sample(w, 30*time.Second, false, leak); len(fresh) != 1 {
		t.Fatalf("fresh leaks: %v", fresh)
	}
	leak.Packets = 9
	if fresh := sample(w, 40*time.Second, false, leak); len(fresh) != 0 {
		t.Fatalf("a known leak is not fresh again: %v", fresh)
	}
	if o := check(w); o.Status != Fail || !strings.Contains(o.Detail, "192.168.8.20 > 198.51.100.10:443/tcp at") {
		t.Fatalf("leak: %+v", o)
	}
	if o := check(w); o.Status != Skip {
		t.Fatalf("a new window starts empty: %+v", o)
	}

	// The first sample after start is only a baseline, even with WAN flows.
	w = &LeakWatch{}
	if fresh := sample(w, 0, false, leak); len(fresh) != 0 {
		t.Fatalf("baseline reported %v", fresh)
	}

	// Direct mode: the watcher pauses.
	w = &LeakWatch{}
	sample(w, 0, true, leak)
	sample(w, 10*time.Second, true, leak)
	if o := check(w); o.Status != Skip || !strings.Contains(o.Detail, "direct profile") {
		t.Fatalf("direct: %+v", o)
	}
	if o := (LeakWatchCheck{}).Run(context.Background()); o.Status != Skip {
		t.Fatalf("no watcher: %+v", o)
	}
}
