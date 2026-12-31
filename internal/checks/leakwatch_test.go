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

	// The same clean window on a router that routes IPv6: IPv6 flows are
	// not watched, so it is a warning, not a pass.
	w6 := &LeakWatch{}
	sample(w6, 0, false, tun)
	sample(w6, 10*time.Second, false, tun)
	v6 := LeakWatchCheck{Watch: w6, Now: func() time.Time { return t0.Add(time.Hour) }, V6Route: func() bool { return true }}
	if o := v6.Run(context.Background()); o.Status != Warn || o.Value != "0 IPv4 leaks in 1 samples" || !strings.Contains(o.Detail, "IPv6") {
		t.Fatalf("clean with an IPv6 route: %+v", o)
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

	// Events: a flow that opens and closes between two samples is judged
	// as it opens, without disturbing the sample baseline.
	observe := func(w *LeakWatch, at time.Duration, pause string, flows ...platform.Flow) []string {
		return w.Observe(LeakSample{Flows: flows, LANs: lans, WAN: wan, Pause: pause, At: t0.Add(at)})
	}
	w = &LeakWatch{}
	sample(w, 0, false, tun)
	if fresh := observe(w, time.Second, "", flow(lanHost, farHost, 443, lanHost, 0)); len(fresh) != 0 {
		t.Fatalf("a tunneled connection reported: %v", fresh)
	}
	if fresh := observe(w, 2*time.Second, "", tsFlow); len(fresh) != 0 {
		t.Fatalf("the router's own flow reported: %v", fresh)
	}
	short := flow(lanHost, farHost, 8443, wanIP, 0)
	if fresh := observe(w, 3*time.Second, "", short); len(fresh) != 1 || !strings.Contains(fresh[0], ":8443/tcp") {
		t.Fatalf("a short leak missed: %v", fresh)
	}
	if fresh := observe(w, 4*time.Second, "", short); len(fresh) != 0 {
		t.Fatalf("a known leak is fresh again: %v", fresh)
	}
	sample(w, 10*time.Second, false, tun) // the flow is gone from the table: still a leak
	o := check(w)
	if o.Status != Fail || !strings.Contains(o.Detail, "4 new connections and 1 samples") || !strings.Contains(o.Detail, ":8443/tcp at ") {
		t.Fatalf("event leak: %+v", o)
	}
	// Paused events are not judged; a clean window with events says so.
	w = &LeakWatch{}
	sample(w, 0, false, tun)
	observe(w, time.Second, PauseDirect, short)
	observe(w, 2*time.Second, "", tsFlow)
	sample(w, 10*time.Second, false, tun)
	if o := check(w); o.Status != Pass || o.Value != "0 leaks in 1 new connections and 1 samples" {
		t.Fatalf("paused event: %+v", o)
	}
	// The router's own flows from its LAN address are not leaks, as an
	// event or in a sample.
	w = &LeakWatch{}
	own := OwnAddrs(n)
	probe := flow(routerIP, farHost, 443, wanIP, 0)
	if fresh := w.Observe(LeakSample{Flows: []platform.Flow{probe}, LANs: lans, WAN: wan, Own: own, At: t0}); len(fresh) != 0 {
		t.Fatalf("the router's own probe reported as an event: %v", fresh)
	}
	w.Sample(LeakSample{Flows: []platform.Flow{tsFlow, tun}, LANs: lans, WAN: wan, Own: own, At: t0})
	probe.Packets = 3
	if fresh := w.Sample(LeakSample{Flows: []platform.Flow{tsFlow, tun, probe}, LANs: lans, WAN: wan, Own: own, At: t0.Add(10 * time.Second)}); len(fresh) != 0 {
		t.Fatalf("the router's own probe reported in a sample: %v", fresh)
	}
	if fresh := w.Observe(LeakSample{Flows: []platform.Flow{probe}, LANs: lans, WAN: wan, At: t0}); len(fresh) != 1 {
		t.Fatalf("control: without Own the probe is a leak, got %v", fresh)
	}
	// Carried-over flows are not leaks when they open either.
	w = &LeakWatch{}
	sample(w, 0, false, tun)
	carried := func(key string) bool { return key == short.Key() }
	if fresh := w.Observe(LeakSample{Flows: []platform.Flow{short}, LANs: lans, WAN: wan, Carried: carried, At: t0}); len(fresh) != 0 {
		t.Fatalf("carried flow reported: %v", fresh)
	}
}
