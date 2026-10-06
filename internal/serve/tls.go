package serve

// HTTPS on the tailnet address. tailscaled issues a Let's Encrypt
// certificate for the node's MagicDNS name (the same path `tailscale cert`
// takes) once HTTPS certificates are turned on for the tailnet. The page
// serves it on the Tailscale address only: the LAN address has no name a
// browser would trust, and a self-signed certificate there would mean an
// interstitial on every device, so it stays plain HTTP. Without a
// certificate the tailnet address stays plain HTTP too, which Tailscale
// still encrypts on the wire.
//
// The certificate is fetched in the background (a fetch can take a minute
// and a half), checked for expiry and name on every recheck, and dropped
// when it no longer fits, so the address comes back as plain HTTP rather
// than serving a certificate a browser refuses. Plain HTTP sent to the
// HTTPS port (an old bookmark, the bare address, the short name) gets a
// redirect to the full name.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// certRefresh is how often the certificate is read again from tailscaled,
// which renews it well before it expires; certRetry is how soon a failed
// read is tried again (HTTPS may be turned on for the tailnet later).
// certMargin: a certificate this close to expiry is no longer served.
// tailscaled renews at about two thirds of the 90 day lifetime, so one
// this close to the end means renewal has been failing for weeks; a
// fresh one is asked for from twice the margin before.
// firstCertWait bounds how long a tailnet listener waits at start for the
// first fetch before it binds plain HTTP (it moves to HTTPS when the
// certificate arrives).
const (
	certRefresh   = 24 * time.Hour
	certRetry     = 5 * time.Minute
	certMargin    = 6 * time.Hour
	firstCertWait = 10 * time.Second
)

// TailnetTLS holds the certificate for the tailnet address and fetches it
// from tailscaled: at first use, and again every Refresh.
type TailnetTLS struct {
	// Fetch returns the MagicDNS name and its key and certificate as PEM.
	// On an error the name is still returned when it is known.
	Fetch   func(ctx context.Context) (domain string, pem []byte, err error)
	Refresh time.Duration // certRefresh when zero; a failed read is retried sooner

	now func() time.Time // tests move the clock

	fetchMu sync.Mutex // one fetch at a time

	mu      sync.Mutex
	cert    *tls.Certificate
	domain  string
	next    time.Time // when to ask tailscaled again
	lastErr string
	first   chan struct{} // closed once the first fetch has been tried
}

// ErrNoTailscale means there is no tailscaled on this system, so there is
// no tailnet address to serve HTTPS on and nothing worth logging.
var ErrNoTailscale = errors.New("tailscaled is not installed")

// TailnetCertFetcher reads the node's name from tailscaled and asks it for
// the certificate.
func TailnetCertFetcher(socket string) func(ctx context.Context) (string, []byte, error) {
	return func(ctx context.Context) (string, []byte, error) {
		if _, err := os.Stat(socket); errors.Is(err, fs.ErrNotExist) {
			return "", nil, ErrNoTailscale
		}
		st, err := platform.ReadTailscaleStatus(ctx, socket)
		if err != nil {
			return "", nil, err
		}
		if !st.Running() || st.DNSName == "" {
			return "", nil, errors.New("tailscaled is not connected, no MagicDNS name yet")
		}
		pem, err := platform.ReadTailscaleCert(ctx, socket, st.DNSName)
		return st.DNSName, pem, err
	}
}

// Config returns a TLS configuration serving the held certificate, or nil
// when none is held. The certificate is looked up per handshake, so a
// refreshed one is served without rebinding.
func (t *TailnetTLS) Config() *tls.Config {
	if t == nil || t.current() == nil {
		return nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := t.current(); c != nil {
				return c, nil
			}
			return nil, errors.New("no certificate")
		},
	}
}

// Domain is the name the held certificate is for, or "".
func (t *TailnetTLS) Domain() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.domain
}

func (t *TailnetTLS) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *TailnetTLS) current() *tls.Certificate {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cert
}

// held reports whether a usable certificate is held, dropping one that
// has come too close to expiry. It never fetches, so it never waits.
func (t *TailnetTLS) held() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropUnusable(t.clock())
	return t.cert != nil
}

// firstDone is closed once the first fetch has been tried.
func (t *TailnetTLS) firstDone() chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.first == nil {
		t.first = make(chan struct{})
	}
	return t.first
}

// markFirst records that the first fetch has been tried.
func (t *TailnetTLS) markFirst() {
	ch := t.firstDone()
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-ch:
	default:
		close(ch)
	}
}

// waitFirst waits, at most d, for the first fetch to be tried, so a
// tailnet listener at start binds HTTPS straight away when it can.
func (t *TailnetTLS) waitFirst(ctx context.Context, d time.Duration) {
	if t == nil || t.Fetch == nil {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-t.firstDone():
	case <-timer.C:
	case <-ctx.Done():
	}
}

// certProblem says why c should not be served for domain at now: it is
// within certMargin of expiry, or not for that name. It fills in c.Leaf.
func certProblem(c *tls.Certificate, domain string, now time.Time) error {
	if c.Leaf == nil {
		if len(c.Certificate) == 0 {
			return errors.New("no certificate in the pair")
		}
		var err error
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return err
		}
	}
	leaf := c.Leaf
	if !now.Before(leaf.NotAfter.Add(-certMargin)) {
		return fmt.Errorf("the certificate for %s expires %s", domain, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return fmt.Errorf("the certificate is not for %s (it names %s)", domain, strings.Join(leaf.DNSNames, ", "))
	}
	return nil
}

// dropUnusable lets go of a held certificate that is too close to expiry,
// and asks tailscaled again at once. Callers hold mu.
func (t *TailnetTLS) dropUnusable(now time.Time) {
	if t.cert == nil {
		return
	}
	if err := certProblem(t.cert, t.domain, now); err != nil {
		t.drop(now, err.Error())
	}
}

// drop forgets the held certificate. Callers hold mu.
func (t *TailnetTLS) drop(now time.Time, why string) {
	log.Printf("transmog: no longer serving https on the tailnet address: %s; plain http there until a new certificate arrives", why)
	t.cert, t.domain = nil, ""
	if now.Before(t.next) {
		t.next = now
	}
}

// refresh fetches the certificate when it is time to (none held yet, the
// held one is Refresh old or nearing expiry, or a failed read is certRetry
// old) and reports whether a usable one is held afterwards. A failure is
// logged once per distinct reason (HTTPS not enabled in the tailnet is the
// usual one). A held certificate survives a failed read only while it is
// still usable and for the node's current name.
func (t *TailnetTLS) refresh(ctx context.Context) bool {
	if t == nil || t.Fetch == nil {
		return false
	}
	defer t.markFirst()
	every, retry := t.Refresh, certRetry
	if every == 0 {
		every = certRefresh
	}
	if retry > every {
		retry = every
	}
	t.fetchMu.Lock()
	defer t.fetchMu.Unlock()
	t.mu.Lock()
	t.dropUnusable(t.clock())
	held, due := t.cert != nil, !t.clock().Before(t.next)
	t.mu.Unlock()
	if !due {
		return held
	}
	domain, pem, err := t.Fetch(ctx)
	var cert tls.Certificate
	if err == nil {
		cert, err = tls.X509KeyPair(pem, pem)
	}
	if err == nil {
		err = certProblem(&cert, domain, t.clock())
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	if err != nil {
		if t.cert != nil && domain != "" && !strings.EqualFold(domain, t.domain) {
			t.drop(now, "the tailnet name is now "+domain+", the certificate is for "+t.domain)
		}
		t.dropUnusable(now)
		if msg := err.Error(); msg != t.lastErr && !errors.Is(err, ErrNoTailscale) {
			if t.cert != nil {
				log.Printf("transmog: could not renew the certificate for %s, still serving the one held: %v", t.domain, err)
			} else {
				log.Printf("transmog: no certificate for the tailnet address, serving plain http there: %v", err)
			}
			t.lastErr = msg
		}
		t.next = now.Add(retry)
		return t.cert != nil
	}
	if t.cert == nil || t.lastErr != "" {
		log.Printf("transmog: certificate for %s read from tailscaled", domain)
	}
	// Ask again after every, or from twice the margin before expiry,
	// whichever is sooner, but never more often than retry.
	next := now.Add(every)
	if renew := cert.Leaf.NotAfter.Add(-2 * certMargin); renew.Before(next) {
		next = renew
	}
	if soonest := now.Add(retry); next.Before(soonest) {
		next = soonest
	}
	t.cert, t.domain, t.next, t.lastErr = &cert, domain, next, ""
	return true
}

// ---- plain HTTP on the HTTPS port ------------------------------------------

// tlsHandshakeRecord is the first byte of every TLS connection (a
// handshake record); anything else on the HTTPS port is plain HTTP or
// noise.
const tlsHandshakeRecord = 0x16

// maxRequestLine bounds what is read of a plain request line; maxTarget
// bounds the path carried over into the redirect.
const (
	maxRequestLine = 2048
	maxTarget      = 1024
)

// errPlainHTTP ends the TLS handshake of a plain HTTP request, once it has
// been answered with a redirect.
var errPlainHTTP = errors.New("plain http on the https port, redirected")

// redirectPlain wraps the TCP listener under the TLS one: a connection
// whose first byte is not a TLS handshake gets a minimal redirect to
// https://<name>:<port><path> and is closed, instead of Go's "client sent
// an HTTP request to an HTTPS server". The check runs in the connection's
// own goroutine, on its first read, so Accept never waits for a client.
func redirectPlain(ln net.Listener, t *TailnetTLS, port uint16) net.Listener {
	return &sniffListener{Listener: ln, t: t, port: port}
}

type sniffListener struct {
	net.Listener
	t    *TailnetTLS
	port uint16
}

func (s *sniffListener) Accept() (net.Conn, error) {
	c, err := s.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &sniffConn{Conn: c, br: bufio.NewReaderSize(c, maxRequestLine), l: s}, nil
}

type sniffConn struct {
	net.Conn
	br      *bufio.Reader
	l       *sniffListener
	checked bool
	err     error
}

// Read is called by the TLS server; the first call looks at the first
// byte. The server's handshake deadline bounds the wait.
func (c *sniffConn) Read(p []byte) (int, error) {
	if !c.checked {
		c.checked = true
		if b, err := c.br.Peek(1); err == nil && b[0] != tlsHandshakeRecord {
			c.err = c.redirect()
		}
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.br.Read(p)
}

// redirect answers a plain HTTP request with a 301 to the same path on the
// HTTPS name. The redirect is not cached (no-store): should the
// certificate go, the address serves plain HTTP again, and a cached
// redirect would point at an HTTPS page that no longer answers.
func (c *sniffConn) redirect() error {
	line, _ := c.br.ReadSlice('\n')
	resp := "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	if host := c.l.t.Domain(); host != "" {
		loc := "https://" + net.JoinHostPort(host, strconv.Itoa(int(c.l.port))) + requestTarget(line)
		resp = "HTTP/1.1 301 Moved Permanently\r\nLocation: " + loc +
			"\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	}
	_, _ = io.WriteString(c.Conn, resp)
	// Read what is left of the request (briefly, and only so much) before
	// the connection is closed: closing with unread data resets it, and
	// the reset can reach the browser before the answer does.
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = c.Conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = io.CopyN(io.Discard, c.br, 64<<10)
	return errPlainHTTP
}

// requestTarget is the path of a request line ("GET /x?y HTTP/1.1"), or
// "/" unless it is a plain absolute path: printable ASCII without spaces
// or backslashes, not starting with "//", at most maxTarget bytes. Nothing
// from the client reaches the Location header otherwise.
func requestTarget(line []byte) string {
	s := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
	parts := strings.Split(s, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return "/"
	}
	target := parts[1]
	if len(target) > maxTarget || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return "/"
	}
	for i := 0; i < len(target); i++ {
		if b := target[i]; b <= ' ' || b >= 0x7f || b == '\\' {
			return "/"
		}
	}
	return target
}

// ---- the server's error log -------------------------------------------------

// handshakeLogEvery is how often a TLS handshake error may reach the log.
const handshakeLogEvery = 10 * time.Minute

var handshakeLine = []byte("http: TLS handshake error")

// QuietHandshakes passes an http.Server's error log through to w, except
// that "TLS handshake error" lines (scanners on the tailnet port, a plain
// HTTP request redirected, a browser dropping a connection) reach w at
// most once every handshakeLogEvery; the next one that does says how many
// were left out.
func QuietHandshakes(w io.Writer) io.Writer {
	return &handshakeFilter{w: w, every: handshakeLogEvery, now: time.Now}
}

type handshakeFilter struct {
	w     io.Writer
	every time.Duration
	now   func() time.Time

	mu      sync.Mutex
	last    time.Time
	skipped int
}

// Write takes one log line, as log.Logger writes them.
func (f *handshakeFilter) Write(p []byte) (int, error) {
	i := bytes.Index(p, handshakeLine)
	if i < 0 {
		return f.w.Write(p)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if !f.last.IsZero() && now.Sub(f.last) < f.every {
		f.skipped++
		return len(p), nil
	}
	if f.skipped > 0 {
		// The same date prefix as the line it comes with.
		note := fmt.Sprintf("%shttp: %d more TLS handshake errors since %s were not logged\n",
			p[:i], f.skipped, f.last.Format("15:04"))
		if _, err := io.WriteString(f.w, note); err != nil {
			return 0, err
		}
	}
	f.last, f.skipped = now, 0
	if _, err := f.w.Write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}
