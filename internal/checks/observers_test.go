package checks

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// Documentation-range addresses stand in for public IPs in tests.
var (
	ipA  = netip.MustParseAddr("203.0.113.7")
	ipB  = netip.MustParseAddr("198.51.100.9")
	ip6A = netip.MustParseAddr("2001:db8::7")
)

func TestParseObservedIP(t *testing.T) {
	tests := []struct {
		name, body, format string
		want               netip.Addr
		wantErr            bool
	}{
		{"plain v4", "203.0.113.7\n", "text", ipA, false},
		{"plain v6", "  2001:db8::7 ", "text", ip6A, false},
		{"v4-mapped v6 is unmapped", "::ffff:203.0.113.7", "text", ipA, false},
		{"trace", "fl=1\nh=www.cloudflare.com\nip=203.0.113.7\nts=1\n", "trace", ipA, false},
		{"trace without ip line", "fl=1\nh=x\n", "trace", netip.Addr{}, true},
		{"html captive portal", "<html>Please log in</html>", "text", netip.Addr{}, true},
		{"empty", "", "text", netip.Addr{}, true},
		{"trace body in text format", "ip=203.0.113.7", "text", netip.Addr{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseObservedIP([]byte(tt.body), tt.format)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// serve starts a test server running h and returns an observer pointing at it.
func serve(t *testing.T, operator string, h http.HandlerFunc) config.Observer {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return config.Observer{URL: srv.URL, Operator: operator, Format: "text"}
}

// hang never answers. It returns once the client gives up, or after a
// ceiling: when a request body is left unread, the server cannot notice the
// client leaving, and srv.Close would otherwise wait forever.
func hang() http.HandlerFunc {
	return func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}
}

func reply(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }
}

func TestObserveOneRejectsBadAnswers(t *testing.T) {
	client := NewHTTPClient("tcp4", 300*time.Millisecond)
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantV6  bool
		errHas  string
	}{
		{"private address", reply("192.168.50.10"), false, "non-public"},
		{"tailnet address", reply("100.101.102.103"), false, "non-public"},
		{"loopback", reply("127.0.0.1"), false, "non-public"},
		{"wrong family", reply("2001:db8::7"), false, "wrong address family"},
		{"v4 answer to v6 query", reply("203.0.113.7"), true, "wrong address family"},
		{"not an IP", reply("hello"), false, "not an IP"},
		{"oversized body", reply(strings.Repeat("x", maxSmallBody+1)), false, "too large"},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, false, "HTTP 500"},
		{"redirect is not followed", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://portal.example/login", http.StatusFound)
		}, false, "HTTP 302"},
		{"slow server times out", hang(), false, "Client.Timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := observeOne(context.Background(), client, serve(t, "op", tt.handler), tt.wantV6, time.Now)
			if obs.Err == nil || !strings.Contains(obs.Err.Error(), tt.errHas) {
				t.Fatalf("err = %v, want it to mention %q", obs.Err, tt.errHas)
			}
			if obs.Addr.IsValid() {
				t.Fatalf("rejected answer must not carry an address, got %v", obs.Addr)
			}
		})
	}
}

func TestObserveOneAcceptsPublicAnswer(t *testing.T) {
	client := NewHTTPClient("tcp4", time.Second)
	obs := observeOne(context.Background(), client, serve(t, "op", reply("203.0.113.7\n")), false, time.Now)
	if obs.Err != nil || obs.Addr != ipA {
		t.Fatalf("got %v / %v, want %v", obs.Addr, obs.Err, ipA)
	}
	if strings.Contains(obs.Host, "/") || strings.Contains(obs.Host, "http") {
		t.Fatalf("Host must be a bare host, got %q", obs.Host)
	}
}

func TestObserverSendsOnlyUserAgent(t *testing.T) {
	client := NewHTTPClient("tcp4", time.Second)
	var gotUA string
	o := serve(t, "op", func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Write([]byte("203.0.113.7"))
	})
	observeOne(context.Background(), client, o, false, time.Now)
	if gotUA != UserAgent {
		t.Fatalf("User-Agent = %q, want %q", gotUA, UserAgent)
	}
}

// A proxy from the environment would make us report the proxy's egress
// instead of our own, so the transport must never consult it.
func TestHTTPClientIgnoresProxyEnvironment(t *testing.T) {
	tr := NewHTTPClient("tcp4", time.Second).Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("transport must not use a proxy")
	}
}

func obsOK(op string, a netip.Addr) Observation { return Observation{Operator: op, Host: op, Addr: a} }
func obsErr(op string) Observation {
	return Observation{Operator: op, Host: op, Err: errors.New("timeout")}
}

func TestAgree(t *testing.T) {
	tests := []struct {
		name   string
		obs    []Observation
		wantOK bool
		want   netip.Addr
		reason string
	}{
		{"nothing answered", []Observation{obsErr("a"), obsErr("b"), obsErr("c")}, false, netip.Addr{}, "no observer"},
		{"no observers at all", nil, false, netip.Addr{}, "no observer"},
		{"one operator", []Observation{obsOK("a", ipA), obsErr("b"), obsErr("c")}, false, netip.Addr{}, "only 1 operator"},
		{"same operator twice is one vote", []Observation{obsOK("cf", ipA), obsOK("cf", ipA), obsErr("c")}, false, netip.Addr{}, "only 1 operator"},
		{"two operators agree", []Observation{obsOK("a", ipA), obsOK("b", ipA), obsErr("c")}, true, ipA, ""},
		{"three agree", []Observation{obsOK("a", ipA), obsOK("b", ipA), obsOK("c", ipA)}, true, ipA, ""},
		{"two agree one disagrees", []Observation{obsOK("a", ipA), obsOK("b", ipA), obsOK("c", ipB)}, false, netip.Addr{}, "disagree"},
		{"split", []Observation{obsOK("a", ipA), obsOK("b", ipB)}, false, netip.Addr{}, "disagree"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := agree(tt.obs)
			if got.ok != tt.wantOK || got.addr != tt.want {
				t.Fatalf("agree = %+v, want ok=%v addr=%v", got, tt.wantOK, tt.want)
			}
			if !strings.Contains(got.reason, tt.reason) {
				t.Fatalf("reason %q does not mention %q", got.reason, tt.reason)
			}
		})
	}
}
