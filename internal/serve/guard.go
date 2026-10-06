package serve

import (
	"net/http"
	"strings"
	"sync"
)

// HostSet is the set of Host header values the server answers to: every
// bound address, plus names such as the Beryl's MagicDNS name. It grows as
// listeners come up.
type HostSet struct {
	mu sync.RWMutex
	m  map[string]bool
}

// NewHostSet returns an empty set.
func NewHostSet() *HostSet { return &HostSet{m: map[string]bool{}} }

// Add allows a host[:port] value.
func (h *HostSet) Add(host string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.m[strings.ToLower(host)] = true
}

// Remove drops a host[:port] value, for an address no longer served.
func (h *HostSet) Remove(host string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.m, strings.ToLower(host))
}

// Allowed reports whether a request's Host header is ours.
func (h *HostSet) Allowed(host string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.m[strings.ToLower(host)]
}

// csrfHeader must be present on every state-changing request. Browsers
// cannot add a custom header to a cross-origin request without a CORS
// preflight, and this server never grants one.
const csrfHeader = "X-Transmog"

const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Guard wraps the API and page with the checks that make a no-login LAN
// service safe to open in a browser:
//
//   - Host allowlist: defeats DNS rebinding, where a hostile page makes its
//     own name resolve to 192.168.8.1 and then reads our responses.
//   - POST needs X-Transmog: 1 and, when the browser sends Origin, the same
//     origin: defeats cross-site request forgery from any other tab.
//   - Strict CSP and friends: the page loads nothing from anywhere else.
func Guard(hosts *HostSet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")

		if !hosts.Allowed(r.Host) {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			if r.Header.Get(csrfHeader) != "1" {
				http.Error(w, "missing "+csrfHeader+" header", http.StatusForbidden)
				return
			}
			scheme := "http://"
			if r.TLS != nil {
				scheme = "https://"
			}
			if origin := r.Header.Get("Origin"); origin != "" && !strings.EqualFold(origin, scheme+r.Host) {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		default:
			// OPTIONS included: no preflight is ever granted.
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}
