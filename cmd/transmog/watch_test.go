package main

import (
	"bytes"
	"context"
	"log"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
)

// Seen on a live router: connections opened while GL applied the exit node
// after a switch to home were judged as leaks. The watcher now waits out
// the switch.
func TestLeakPause(t *testing.T) {
	flip := time.Date(2026, 9, 26, 12, 29, 53, 0, time.UTC)
	home := &serve.Intent{Profile: "home", Since: flip}
	for _, c := range []struct {
		name string
		in   *serve.Intent
		at   time.Duration
		want string
	}{
		{"unknown intent", nil, time.Minute, checks.PauseUnknown},
		{"no tunnel", &serve.Intent{Profile: "none", Since: flip}, time.Minute, checks.PauseNoTunnel},
		{"direct", &serve.Intent{Profile: "direct", Since: flip}, time.Minute, checks.PauseDirect},
		{"switch still moving", &serve.Intent{Profile: "direct", Moving: "home", Since: flip}, time.Minute, checks.PauseDirect},
		{"home, 10 s after the flip", home, 10 * time.Second, checks.PauseSettling},
		{"home, settled", home, agent.SwitchSettle, ""},
	} {
		if got := leakPause(c.in, flip.Add(c.at)); got != c.want {
			t.Errorf("%s: got %q", c.name, got)
		}
	}
}

// testFeed is a leakFeed with counting fakes: table reads, sides lookups
// and judged batches (true for an event) are counted, and the clock is the
// test's.
type testFeed struct {
	reads, sides atomic.Int32
	judged       chan bool
	tick         chan time.Time
	events       chan []platform.Flow
	log          bytes.Buffer

	mu    sync.Mutex
	at    time.Time
	table []platform.Flow
}

var (
	feedRouter = netip.MustParseAddr("192.168.8.1")
	feedFar    = netip.MustParseAddr("198.51.100.10")
)

func lanFlow(host byte, sport uint16) platform.Flow {
	src := netip.AddrFrom4([4]byte{192, 168, 8, host})
	return platform.Flow{Proto: "tcp", OrigSrc: src, OrigDst: feedFar, OrigSport: sport, OrigDport: 443, ReplySrc: feedFar, ReplyDst: src}
}

func newTestFeed(t0 time.Time) *testFeed {
	return &testFeed{judged: make(chan bool, 1024), tick: make(chan time.Time), events: make(chan []platform.Flow, 1024), at: t0}
}

func (tf *testFeed) feed() leakFeed {
	n := checks.Network{RouterAddr: feedRouter, Locals: []platform.LocalAddr{
		{Interface: "br-lan", Addr: feedRouter, Prefix: netip.MustParsePrefix("192.168.8.0/24")},
	}}
	return leakFeed{
		read: func() ([]platform.Flow, error) {
			tf.reads.Add(1)
			tf.mu.Lock()
			defer tf.mu.Unlock()
			return append([]platform.Flow(nil), tf.table...), nil
		},
		events: tf.events,
		tick:   tf.tick,
		sides:  func() leakSides { tf.sides.Add(1); return sidesOf(n) },
		judge:  func(_ []platform.Flow, _ leakSides, event bool) { tf.judged <- event },
		now: func() time.Time {
			tf.mu.Lock()
			defer tf.mu.Unlock()
			return tf.at
		},
		logger: log.New(&tf.log, "", 0),
	}
}

func (tf *testFeed) set(at time.Time, table ...platform.Flow) {
	tf.mu.Lock()
	tf.at, tf.table = at, table
	tf.mu.Unlock()
}

// waitJudged waits for the next judged batch and checks its kind.
func (tf *testFeed) waitJudged(t *testing.T, event bool) {
	t.Helper()
	select {
	case got := <-tf.judged:
		if got != event {
			t.Fatalf("judged an event=%v batch, want event=%v", got, event)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing judged")
	}
}

func startFeed(tf *testFeed) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { tf.feed().run(ctx); close(done) }()
	return func() { cancel(); <-done }
}

// Seen in review: every event batch triggered a full read of the
// connection table, so a busy LAN meant thousands of reads of
// /proc/net/nf_conntrack a minute on a small router. Events are only
// judged; the table is read at start and once per tick.
func TestLeakFeedReadsTheTableOncePerTick(t *testing.T) {
	tf := newTestFeed(time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC))
	stop := startFeed(tf)
	tf.waitJudged(t, false) // the read at start
	const n = 200
	for i := 0; i < n; i++ {
		tf.events <- []platform.Flow{lanFlow(20, uint16(1000+i))}
	}
	for i := 0; i < n; i++ {
		tf.waitJudged(t, true)
	}
	if r, s := tf.reads.Load(), tf.sides.Load(); r != 1 || s != 1 {
		t.Fatalf("%d events: %d table reads and %d sides lookups, want 1 and 1", n, r, s)
	}
	tf.tick <- time.Time{}
	tf.waitJudged(t, false)
	if r, s := tf.reads.Load(), tf.sides.Load(); r != 2 || s != 2 {
		t.Fatalf("after a tick: %d table reads and %d sides lookups, want 2 and 2", r, s)
	}
	close(tf.events) // the feed ends: table reads go on
	tf.tick <- time.Time{}
	tf.waitJudged(t, false)
	stop()
	if r := tf.reads.Load(); r != 3 {
		t.Fatalf("after the feed ended: %d table reads, want 3", r)
	}
}

// The subscription succeeds even where the kernel sends no events (the
// conntrack netlink module is missing). New LAN flows in the table with
// no event for five minutes say so in the log, once. The router's own
// flows do not count.
func TestLeakFeedSaysWhenEventsSeemMissing(t *testing.T) {
	t0 := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		event bool          // an event arrives a minute before the last tick
		add   platform.Flow // the flow new in the table
		warn  bool
	}{
		{"silent feed, new LAN flows", false, lanFlow(21, 2000), true},
		{"events arriving", true, lanFlow(21, 2000), false},
		{"only the router's own flow is new", false, lanFlow(1, 2000), false},
	} {
		tf := newTestFeed(t0)
		tf.set(t0, lanFlow(20, 1000))
		stop := startFeed(tf)
		tf.waitJudged(t, false)

		tf.set(t0.Add(2*time.Minute), lanFlow(20, 1000), tc.add)
		tf.tick <- time.Time{}
		tf.waitJudged(t, false)
		if tc.event {
			tf.set(t0.Add(5*time.Minute), lanFlow(20, 1000), tc.add)
			tf.events <- []platform.Flow{tc.add}
			tf.waitJudged(t, true)
		}
		for i := 0; i < 2; i++ {
			tf.set(t0.Add(6*time.Minute+time.Duration(i)*watchEvery), lanFlow(20, 1000), tc.add)
			tf.tick <- time.Time{}
			tf.waitJudged(t, false)
		}
		stop()
		got := strings.Count(tf.log.String(), "events seem unavailable")
		if want := map[bool]int{true: 1, false: 0}[tc.warn]; got != want {
			t.Errorf("%s: logged %d times, want %d: %q", tc.name, got, want, tf.log.String())
		}
	}
}

// The journal gets the first leak at once and then one line a minute at
// most, however many connections leak in between; none is dropped.
func TestLeakLinesAreHeldToOneAMinute(t *testing.T) {
	var l leakLines
	t0 := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	if due := l.add([]string{"a"}, t0); len(due) != 1 {
		t.Fatalf("the first leak is written at once: %v", due)
	}
	for i := 1; i <= 5; i++ {
		if due := l.add([]string{"b"}, t0.Add(time.Duration(i)*10*time.Second)); due != nil {
			t.Fatalf("a line %d seconds after the last one: %v", i*10, due)
		}
	}
	// The next table read after the minute, with nothing new of its own.
	if due := l.add(nil, t0.Add(leakLineEvery)); len(due) != 5 {
		t.Fatalf("held leaks are written once the minute is up: %v", due)
	}
	if due := l.add(nil, t0.Add(2*leakLineEvery)); due != nil {
		t.Fatalf("nothing pending, nothing written: %v", due)
	}
}
