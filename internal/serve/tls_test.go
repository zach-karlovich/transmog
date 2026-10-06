package serve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testName = "beryl.tail1234.ts.net"

// fakeCerts is a tailscaled stand-in: it hands out whatever pair it holds,
// or an error, for a name.
type fakeCerts struct {
	mu     sync.Mutex
	domain string
	pem    []byte
	err    error
	calls  int
}

func (f *fakeCerts) set(domain string, pem []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domain, f.pem, f.err = domain, pem, err
}

func (f *fakeCerts) fetch(context.Context) (string, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.domain, f.pem, f.err
}

// A held certificate is served only while it fits: it is dropped near
// expiry, when it names someone else, and when the node's name changes,
// even if tailscaled cannot hand out a new one.
func TestCertificateIsDroppedWhenItNoLongerFits(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	good := selfSignedPEM(t, testName, now.Add(48*time.Hour))
	f := &fakeCerts{}
	tt := &TailnetTLS{Fetch: f.fetch, Refresh: time.Minute, now: clock}
	ctx := context.Background()

	f.set(testName, good, nil)
	if !tt.refresh(ctx) || tt.Domain() != testName || tt.Config() == nil {
		t.Fatal("a good certificate was not taken")
	}
	// tailscaled stops answering: the held one is still fine.
	f.set(testName, nil, errors.New("tailscaled is not answering"))
	now = now.Add(2 * time.Minute)
	if !tt.refresh(ctx) || !tt.held() {
		t.Fatal("a usable certificate was dropped on a failed renewal")
	}
	// Within the margin of expiry, held() drops it without fetching.
	calls := f.calls
	now = now.Add(48*time.Hour - certMargin)
	if tt.held() || tt.Domain() != "" || tt.Config() != nil || f.calls != calls {
		t.Fatalf("a certificate %v from expiry is still served (calls %d)", certMargin, f.calls-calls)
	}
	// A certificate that arrives already near expiry is not taken.
	f.set(testName, selfSignedPEM(t, testName, now.Add(time.Hour)), nil)
	if tt.refresh(ctx) {
		t.Fatal("a certificate an hour from expiry was taken")
	}
	// Nor one for another name.
	now = now.Add(time.Hour)
	f.set(testName, selfSignedPEM(t, "other.tail1234.ts.net", now.Add(48*time.Hour)), nil)
	if tt.refresh(ctx) {
		t.Fatal("a certificate for another name was taken")
	}
	// The node is renamed and tailscaled has no certificate for the new
	// name yet: the old one goes.
	now = now.Add(time.Hour)
	f.set(testName, selfSignedPEM(t, testName, now.Add(48*time.Hour)), nil)
	if !tt.refresh(ctx) {
		t.Fatal("a good certificate was not taken")
	}
	now = now.Add(2 * time.Minute)
	f.set("travel.tail1234.ts.net", nil, errors.New("certificate not ready"))
	if tt.refresh(ctx) || tt.held() {
		t.Fatal("the certificate for the old name is still served")
	}
}

// A good certificate is asked for again before it nears expiry, but never
// more often than the retry interval.
func TestCertificateRenewsBeforeTheMargin(t *testing.T) {
	now := time.Now()
	f := &fakeCerts{}
	tt := &TailnetTLS{Fetch: f.fetch, now: func() time.Time { return now }}
	f.set(testName, selfSignedPEM(t, testName, now.Add(3*certMargin)), nil)
	if !tt.refresh(context.Background()) {
		t.Fatal("not taken")
	}
	if want := now.Add(certMargin); !tt.next.Equal(tt.cert.Leaf.NotAfter.Add(-2*certMargin)) || tt.next.After(want.Add(time.Second)) {
		t.Fatalf("next fetch at %v, want before %v", tt.next, want)
	}
	f.set(testName, selfSignedPEM(t, testName, now.Add(2*certMargin+time.Minute)), nil)
	now = tt.next
	tt.refresh(context.Background())
	if tt.next.Before(now.Add(certRetry)) {
		t.Fatalf("asks again in %v", tt.next.Sub(now))
	}
}

// startListeners runs l until the test ends.
func startListeners(t *testing.T, l *Listeners) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func tlsListeners(t *testing.T, tt *TailnetTLS, every time.Duration) (*Listeners, netip.AddrPort) {
	t.Helper()
	ap := freeLoopbackPort(t)
	l := &Listeners{
		Server: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil {
				w.Header().Set("X-Scheme", "https")
			} else {
				w.Header().Set("X-Scheme", "http")
			}
			w.WriteHeader(http.StatusNoContent)
		}), ErrorLog: log.New(io.Discard, "", 0)},
		Hosts: NewHostSet(), Port: ap.Port(), Fixed: []netip.AddrPort{ap},
		TLS:        tt,
		secureAddr: func(a netip.Addr) bool { return a.IsLoopback() },
		every:      every,
	}
	return l, ap
}

func schemeServed(ap netip.AddrPort) string {
	c := &http.Client{Timeout: time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, s := range []string{"https", "http"} {
		if resp, err := c.Get(s + "://" + ap.String() + "/"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				return resp.Header.Get("X-Scheme")
			}
		}
	}
	return ""
}

// When the held certificate goes, the HTTPS listener is bound again as
// plain HTTP, and when one comes back, as HTTPS: both at once, not after
// the retry interval (an hour here, so a wait would fail the test).
func TestListenerSwapsSchemeWithoutWaiting(t *testing.T) {
	var nowNS atomic.Int64
	nowNS.Store(time.Now().UnixNano())
	clock := func() time.Time { return time.Unix(0, nowNS.Load()) }
	f := &fakeCerts{}
	f.set(testName, selfSignedPEM(t, testName, time.Now().Add(48*time.Hour)), nil)
	tt := &TailnetTLS{Fetch: f.fetch, Refresh: time.Millisecond, now: clock}
	l, ap := tlsListeners(t, tt, time.Hour)
	startListeners(t, l)

	waitFor(t, func() bool { return schemeServed(ap) == "https" })
	// Two days later the certificate is past its margin and tailscaled
	// has nothing new.
	f.set(testName, nil, errors.New("renewal failed"))
	nowNS.Add(int64(48 * time.Hour))
	l.syncTLS(tt.held())
	waitFor(t, func() bool { return schemeServed(ap) == "http" })

	f.set(testName, selfSignedPEM(t, testName, clock().Add(48*time.Hour)), nil)
	nowNS.Add(int64(time.Minute))
	l.syncTLS(tt.refresh(context.Background()))
	waitFor(t, func() bool { return schemeServed(ap) == "https" })
}

// A fetch that hangs (tailscaled can take 90 s for a certificate) never
// holds up the guard that closes an address on an uplink.
func TestSlowCertificateFetchDoesNotBlockRecheck(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	tt := &TailnetTLS{Fetch: func(ctx context.Context) (string, []byte, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return "", nil, errors.New("timed out")
	}}
	ap := freeLoopbackPort(t)
	var checks atomic.Int32
	var refuse atomic.Bool
	l := &Listeners{
		Server: &http.Server{Handler: http.NotFoundHandler()},
		Hosts:  NewHostSet(), Port: ap.Port(), Fixed: []netip.AddrPort{ap},
		TLS: tt,
		Check: func(aps []netip.AddrPort) []error {
			checks.Add(1)
			errs := make([]error, len(aps))
			if refuse.Load() {
				for i := range errs {
					errs[i] = errors.New("on the uplink")
				}
			}
			return errs
		},
		secureAddr: func(netip.Addr) bool { return false },
		every:      20 * time.Millisecond,
	}
	startListeners(t, l)
	waitFor(t, func() bool { return listening(ap) })
	n := checks.Load()
	refuse.Store(true)
	waitFor(t, func() bool { return !listening(ap) })
	waitFor(t, func() bool { return checks.Load() > n+3 })
}

// Plain HTTP on the HTTPS port gets a redirect to the full name with the
// same path; the request line cannot add headers to the answer; and the
// port still speaks TLS to everyone else.
func TestPlainHTTPOnTheTLSPortIsRedirected(t *testing.T) {
	f := &fakeCerts{}
	f.set(testName, selfSignedPEM(t, testName, time.Now().Add(48*time.Hour)), nil)
	tt := &TailnetTLS{Fetch: f.fetch}
	l, ap := tlsListeners(t, tt, 20*time.Millisecond)
	startListeners(t, l)
	waitFor(t, func() bool { return schemeServed(ap) == "https" })

	base := fmt.Sprintf("https://%s:%d", testName, ap.Port())
	for _, tc := range []struct{ line, want string }{
		{"GET /settings?tab=1 HTTP/1.1", base + "/settings?tab=1"},
		{"GET / HTTP/1.0", base + "/"},
		{"GET /x\rSet-Cookie: a=b HTTP/1.1", base + "/"},
		{"GET /x%0d%0aSet-Cookie:%20a=b HTTP/1.1", base + "/x%0d%0aSet-Cookie:%20a=b"},
		{"GET //evil.example/ HTTP/1.1", base + "/"},
		{"GET http://evil.example/ HTTP/1.1", base + "/"},
		{"GET /" + strings.Repeat("a", maxRequestLine) + " HTTP/1.1", base + "/"},
		{"\x01\x02garbage", base + "/"},
	} {
		c, err := net.DialTimeout("tcp", ap.String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprintf(c, "%s\r\nHost: %s\r\n\r\n", tc.line, ap)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil {
			t.Fatalf("%q: %v", tc.line, err)
		}
		if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != tc.want {
			t.Errorf("%q: %d %q, want 301 %q", tc.line, resp.StatusCode, resp.Header.Get("Location"), tc.want)
		}
		if len(resp.Header.Values("Set-Cookie")) > 0 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%q: headers %v", tc.line, resp.Header)
		}
	}
	if schemeServed(ap) != "https" {
		t.Fatal("TLS stopped working after redirects")
	}
}

func TestRequestTarget(t *testing.T) {
	for line, want := range map[string]string{
		"GET /a/b?c=d HTTP/1.1\r\n": "/a/b?c=d",
		"GET /a/b HTTP/1.1\n":       "/a/b",
		"GET /a b HTTP/1.1\r\n":     "/",
		"GET /a\\b HTTP/1.1\r\n":    "/",
		"GET /caf\xc3\xa9 HTTP/1.1": "/",
		"GET * HTTP/1.1\r\n":        "/",
		"GET /a FTP/1.0\r\n":        "/",
		"":                          "/",
	} {
		if got := requestTarget([]byte(line)); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

// Handshake errors (scanners, mostly) reach the log at most once per
// interval, and the next one that does says how many were left out.
func TestQuietHandshakes(t *testing.T) {
	var buf bytes.Buffer
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	f := &handshakeFilter{w: &buf, every: handshakeLogEvery, now: func() time.Time { return now }}
	lg := log.New(f, "", 0)
	for i := range 5 {
		lg.Printf("http: TLS handshake error from 100.64.0.%d:1234: EOF", i)
	}
	lg.Printf("http: Accept error: too many open files")
	now = now.Add(handshakeLogEvery)
	lg.Printf("http: TLS handshake error from 100.64.0.9:1234: EOF")
	want := "http: TLS handshake error from 100.64.0.0:1234: EOF\n" +
		"http: Accept error: too many open files\n" +
		"http: 4 more TLS handshake errors since 12:00 were not logged\n" +
		"http: TLS handshake error from 100.64.0.9:1234: EOF\n"
	if buf.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", buf.String(), want)
	}
}

// A router without tailscaled has no tailnet address: the fetcher says so
// with ErrNoTailscale, which the refresh does not log.
func TestCertFetcherWithoutTailscale(t *testing.T) {
	_, _, err := TailnetCertFetcher(filepath.Join(t.TempDir(), "tailscaled.sock"))(context.Background())
	if !errors.Is(err, ErrNoTailscale) {
		t.Fatalf("err = %v, want ErrNoTailscale", err)
	}
}
