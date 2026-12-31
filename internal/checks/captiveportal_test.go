package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// probesAt points both default probes at test servers, keeping their
// expected answers.
func probesAt(apple, google string) []PortalProbe {
	p := append([]PortalProbe(nil), DefaultPortalProbes...)
	p[0].URL, p[1].URL = apple+"/hotspot-detect.html", google+"/generate_204"
	return p
}

func realApple() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"))
	}))
}

func realGoogle() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
}

func portal() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://login.hotel.example/splash?x=1", http.StatusFound)
	}))
}

func runPortal(apple, google string) Outcome {
	return CaptivePortal{Client: NewHTTPClient("tcp4", 2*time.Second), Probes: probesAt(apple, google)}.Run(context.Background())
}

func TestCaptivePortalClear(t *testing.T) {
	a, g := realApple(), realGoogle()
	defer a.Close()
	defer g.Close()
	if o := runPortal(a.URL, g.URL); o.Status != Pass || o.Value != "no portal" {
		t.Fatalf("got %+v", o)
	}
}

func TestCaptivePortalIntercepted(t *testing.T) {
	p := portal()
	defer p.Close()
	o := runPortal(p.URL, p.URL)
	if o.Status != Warn || o.Value != PortalPending || !strings.Contains(o.Detail, "http://login.hotel.example") {
		t.Fatalf("got %+v", o)
	}
	if reason, blocked := PortalBlocks(Result{ID: "captive-portal", Value: o.Value}); !blocked || !strings.Contains(reason, "captive portal") {
		t.Fatalf("a pending portal must block: %q %v", reason, blocked)
	}
}

func TestCaptivePortalOffline(t *testing.T) {
	o := runPortal("http://127.0.0.1:1", "http://127.0.0.1:1")
	if o.Status != Warn || o.Value != PortalOffline {
		t.Fatalf("got %+v", o)
	}
}

func TestCaptivePortalOneAnswerIsInconclusive(t *testing.T) {
	a := realApple()
	defer a.Close()
	o := runPortal(a.URL, "http://127.0.0.1:1")
	if o.Status != Warn || o.Value != "inconclusive" {
		t.Fatalf("got %+v", o)
	}
	if _, blocked := PortalBlocks(Result{ID: "captive-portal", Value: o.Value}); blocked {
		t.Fatal("inconclusive must not block the run")
	}
}

func TestBlockedSkipsWithReason(t *testing.T) {
	b := Blocked{Check: EgressV4{}, Reason: "blocked by a captive portal: log in first"}
	if b.Info().ID != "egress-ipv4" {
		t.Fatal("Blocked must keep the check's identity")
	}
	if o := b.Run(context.Background()); o.Status != Skip || !strings.Contains(o.Detail, "captive portal") {
		t.Fatalf("got %+v", o)
	}
}

// With no internet, the resolver check is the one internet check left
// running; behind a portal every one of them skips.
func TestSkipBlockedLeavesTheResolverWhenOffline(t *testing.T) {
	ran := func(value string) map[string]bool {
		list := []Check{EgressV4{}, ResolverIdentity{}, DNSReliability{}, WANExposure{}}
		SkipBlocked(list, Result{ID: "captive-portal", Status: Warn, Value: value})
		out := map[string]bool{}
		for _, c := range list {
			_, skipped := c.(Blocked)
			out[c.Info().ID] = !skipped
		}
		return out
	}
	if got := ran(PortalOffline); got["egress-ipv4"] || got["dns-reliability"] || !got["dns-resolver"] || !got["wan-exposure"] {
		t.Fatalf("no internet: %v", got)
	}
	if got := ran(PortalPending); got["egress-ipv4"] || got["dns-reliability"] || got["dns-resolver"] || !got["wan-exposure"] {
		t.Fatalf("portal: %v", got)
	}
	if got := ran("inconclusive"); !got["egress-ipv4"] || !got["dns-resolver"] {
		t.Fatalf("an inconclusive probe blocks nothing: %v", got)
	}
}

func TestPortalVerdict(t *testing.T) {
	r := Report{Results: []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}}
	if v := r.Verdict(); v.Status != Warn || v.Title != "Not protected yet: captive portal" {
		t.Fatalf("got %+v", v)
	}
}

func clockServer(offset time.Duration) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", time.Now().Add(offset).UTC().Format(http.TimeFormat))
	}))
}

func runClock(offsets ...time.Duration) Outcome {
	var obs []config.Observer
	for i, off := range offsets {
		s := clockServer(off)
		defer s.Close()
		obs = append(obs, config.Observer{URL: s.URL, Operator: string(rune('a' + i))})
	}
	round := &ObserverRound{Client: NewHTTPClient("tcp4", 2*time.Second), Observers: obs}
	return Clock{Round: round}.Run(context.Background())
}

func TestClock(t *testing.T) {
	if o := runClock(0, 0, 0); o.Status != Pass || o.Value != "in sync" {
		t.Errorf("in sync: got %+v", o)
	}
	// The servers are 10 minutes ahead, so this clock is 10 minutes behind.
	if o := runClock(10*time.Minute, 10*time.Minute); o.Status != Fail || !strings.HasSuffix(o.Value, "behind") {
		t.Errorf("far off: got %+v", o)
	}
	if o := runClock(0); o.Status != Warn || o.Value != "unmeasured" {
		t.Errorf("one operator: got %+v", o)
	}
}
