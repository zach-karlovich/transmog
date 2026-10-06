package serve

// HTTPS on the tailnet address. tailscaled issues a Let's Encrypt
// certificate for the node's MagicDNS name (the same path `tailscale cert`
// takes) once HTTPS certificates are turned on for the tailnet. The page
// serves it on the Tailscale address only: the LAN address has no name a
// browser would trust, and a self-signed certificate there would mean an
// interstitial on every device, so it stays plain HTTP. Without a
// certificate the tailnet address stays plain HTTP too, which Tailscale
// still encrypts on the wire.

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// certRefresh is how often the certificate is read again from tailscaled,
// which renews it well before it expires; certRetry is how soon a failed
// read is tried again (HTTPS may be turned on for the tailnet later).
const (
	certRefresh = 24 * time.Hour
	certRetry   = 5 * time.Minute
)

// TailnetTLS holds the certificate for the tailnet address and fetches it
// from tailscaled: at first use, and again every Refresh.
type TailnetTLS struct {
	// Fetch returns the MagicDNS name and its key and certificate as PEM.
	Fetch   func(ctx context.Context) (domain string, pem []byte, err error)
	Refresh time.Duration // certRefresh when zero; a failed read is retried sooner

	fetchMu sync.Mutex // one fetch at a time

	mu      sync.Mutex
	cert    *tls.Certificate
	domain  string
	next    time.Time // when to ask tailscaled again
	lastErr string
}

// TailnetCertFetcher reads the node's name from tailscaled and asks it for
// the certificate.
func TailnetCertFetcher(socket string) func(ctx context.Context) (string, []byte, error) {
	return func(ctx context.Context) (string, []byte, error) {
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

func (t *TailnetTLS) current() *tls.Certificate {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cert
}

// refresh fetches the certificate when it is time to (none held yet, the
// held one is Refresh old, or a failed read is certRetry old) and reports
// whether one is held afterwards. A failure is logged once per distinct
// reason (HTTPS not enabled in the tailnet is the usual one) and leaves
// whatever was held.
func (t *TailnetTLS) refresh(ctx context.Context) bool {
	if t == nil || t.Fetch == nil {
		return false
	}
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
	held, due := t.cert != nil, !time.Now().Before(t.next)
	t.mu.Unlock()
	if !due {
		return held
	}
	domain, pem, err := t.Fetch(ctx)
	var cert tls.Certificate
	if err == nil {
		cert, err = tls.X509KeyPair(pem, pem)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		if msg := err.Error(); msg != t.lastErr {
			log.Printf("transmog: no certificate for the tailnet address, serving plain http there: %v", err)
			t.lastErr = msg
		}
		t.next = time.Now().Add(retry)
		return held
	}
	if t.cert == nil || t.lastErr != "" {
		log.Printf("transmog: certificate for %s read from tailscaled", domain)
	}
	t.cert, t.domain, t.next, t.lastErr = &cert, domain, time.Now().Add(every), ""
	return true
}
