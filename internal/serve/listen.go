package serve

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// ValidListenAddr enforces "never WAN": a listen address must be a specific
// loopback, private (RFC 1918 / ULA) or tailnet address. Wildcards are
// refused, because on the router 0.0.0.0 includes the WAN interface. The
// range is only the first test: Listeners also checks which interface
// holds the address (bind.go), because the WAN can use these ranges too.
func ValidListenAddr(ap netip.AddrPort) error {
	a := ap.Addr().Unmap()
	switch {
	case !ap.IsValid() || ap.Port() == 0:
		return fmt.Errorf("%s: need an address and a port", ap)
	case a.IsUnspecified():
		return fmt.Errorf("%s: refusing to listen on every interface (it would include the WAN)", ap)
	case a.IsLoopback(), a.IsPrivate(), config.IsTailnet(a):
		return nil
	}
	return fmt.Errorf("%s: only loopback, private LAN or tailnet addresses are allowed", ap)
}

// Discover returns addresses and host names that should be served but may
// appear later, such as the router's tailnet IP once Tailscale is up.
type Discover func() (addrs []netip.Addr, names []string)

// retryEvery is how often a failed bind or discovery is retried, and how
// often bound addresses are checked against the interface table again.
const retryEvery = 30 * time.Second

// Listeners binds the HTTP server to fixed addresses and to whatever
// Discover finds, retrying until each is available. Binding can fail at
// boot (br-lan not up yet, Tailscale still connecting); the service keeps
// trying instead of exiting.
type Listeners struct {
	Server   *http.Server
	Hosts    *HostSet
	Port     uint16
	Discover Discover // optional
	// Check vets addresses against the live interface table before every
	// bind and, while they are served, every retry interval: an address
	// that fails it is closed. It returns one error (or nil) per address,
	// and reads the table once per call. nil allows whatever
	// ValidListenAddr allows.
	Check func([]netip.AddrPort) []error
	// Fixed are the addresses served from the start.
	Fixed []netip.AddrPort
	// TLS, when set, serves tailnet addresses over HTTPS whenever it holds
	// a certificate; a tailnet address bound before one arrived is bound
	// again with it.
	TLS *TailnetTLS

	every      time.Duration         // retryEvery; tests shorten it
	secureAddr func(netip.Addr) bool // which addresses get TLS; tests widen it

	mu    sync.Mutex
	bound map[netip.AddrPort]bool // managed by a start goroutine
	live  map[netip.AddrPort]liveListener
	wg    sync.WaitGroup
}

type liveListener struct {
	ln  net.Listener
	tls bool
}

// NewListeners decides where the page is served. On the router: the LAN
// address and, as they appear, the router's own tailnet addresses, each
// only while it is not on an uplink. Elsewhere: loopback. listen, when not
// empty, replaces the defaults (the same checks still apply).
func NewListeners(srv *http.Server, hosts *HostSet, port uint16, router bool, lan netip.Addr, listen []netip.AddrPort) *Listeners {
	l := &Listeners{Server: srv, Hosts: hosts, Port: port, Check: bindCheck(router, ReadNetState), Fixed: listen}
	if len(l.Fixed) == 0 {
		if router {
			l.Fixed = []netip.AddrPort{netip.AddrPortFrom(lan, port)}
			l.Discover = DiscoverTailnet
		} else {
			l.Fixed = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
		}
	}
	return l
}

// Run serves until ctx is done, then shuts the server down.
func (l *Listeners) Run(ctx context.Context) {
	if l.every == 0 {
		l.every = retryEvery
	}
	l.bound = map[netip.AddrPort]bool{}
	l.live = map[netip.AddrPort]liveListener{}
	for _, ap := range l.Fixed {
		l.start(ctx, ap)
	}
	if l.Discover != nil {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.discover(ctx)
		}()
	}
	if l.Check != nil || l.TLS != nil {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.recheck(ctx)
		}()
	}
	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = l.Server.Shutdown(shutCtx)
	l.wg.Wait()
}

func (l *Listeners) discover(ctx context.Context) {
	for {
		addrs, names := l.Discover()
		for _, name := range names {
			l.Hosts.Add(net.JoinHostPort(name, strconv.Itoa(int(l.Port))))
		}
		for _, a := range addrs {
			l.start(ctx, netip.AddrPortFrom(a, l.Port))
		}
		if !sleepCtx(ctx, l.every) {
			return
		}
	}
}

// recheck closes any listener whose address the check now refuses (the
// interface table changed under it, say an uplink took the address). Its
// start goroutine then waits for the address to pass again. It also keeps
// the certificate fresh, and closes a plain listener on a tailnet address
// once a certificate is held, so it comes back as HTTPS.
func (l *Listeners) recheck(ctx context.Context) {
	for sleepCtx(ctx, l.every) {
		l.mu.Lock()
		aps := make([]netip.AddrPort, 0, len(l.live))
		lns := make([]liveListener, 0, len(l.live))
		for ap, ln := range l.live {
			aps, lns = append(aps, ap), append(lns, ln)
		}
		l.mu.Unlock()
		if len(aps) == 0 {
			continue
		}
		closed := map[netip.AddrPort]bool{}
		if l.Check != nil {
			for i, err := range l.Check(aps) { // one read of the interface table per tick
				if err != nil && !errors.Is(err, errNotLocal) {
					log.Printf("transmog: stopped serving %s: %v", aps[i], err)
					l.Hosts.Remove(aps[i].String())
					_ = lns[i].ln.Close()
					closed[aps[i]] = true
				}
			}
		}
		if l.TLS != nil && l.TLS.refresh(ctx) {
			for i, ap := range aps {
				if !closed[ap] && !lns[i].tls && l.wantTLS(ap) {
					log.Printf("transmog: certificate available, moving %s to https", ap)
					_ = lns[i].ln.Close()
				}
			}
		}
	}
}

// wantTLS reports whether ap is served over HTTPS when a certificate is
// held: the tailnet addresses only (tests widen this with secureAddr).
func (l *Listeners) wantTLS(ap netip.AddrPort) bool {
	if l.TLS == nil {
		return false
	}
	if l.secureAddr != nil {
		return l.secureAddr(ap.Addr())
	}
	return config.IsTailnet(ap.Addr().Unmap())
}

// vet applies ValidListenAddr and the interface check.
func (l *Listeners) vet(ap netip.AddrPort) error {
	if err := ValidListenAddr(ap); err != nil {
		return err
	}
	if l.Check != nil {
		return l.Check([]netip.AddrPort{ap})[0]
	}
	return nil
}

// start serves ap in the background unless it is already managed or
// invalid. The goroutine binds once the address passes the checks, and
// binds again if its listener is closed by recheck.
func (l *Listeners) start(ctx context.Context, ap netip.AddrPort) {
	if err := ValidListenAddr(ap); err != nil {
		log.Printf("transmog: %v", err)
		return
	}
	l.mu.Lock()
	if l.bound[ap] {
		l.mu.Unlock()
		return
	}
	l.bound[ap] = true
	l.mu.Unlock()

	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		last := ""
		for {
			err := l.vet(ap)
			var ln net.Listener
			var tcfg *tls.Config
			if err == nil && l.wantTLS(ap) && l.TLS.refresh(ctx) {
				tcfg = l.TLS.Config()
			}
			if err == nil {
				ln, err = listenTCP(ctx, ap)
			}
			if err != nil {
				if msg := err.Error(); msg != last {
					log.Printf("transmog: not serving %s yet: %v (checking every %s)", ap, err, l.every)
					last = msg
				}
				if !sleepCtx(ctx, l.every) {
					return
				}
				continue
			}
			last = ""
			scheme := "http"
			if tcfg != nil {
				ln, scheme = tls.NewListener(ln, tcfg), "https"
			}
			l.setLive(ap, ln, tcfg != nil)
			l.allowHost(ap)
			log.Printf("transmog: serving %s://%s", scheme, ap)
			err = l.Server.Serve(ln)
			l.setLive(ap, nil, false)
			if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
				return
			}
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("transmog: serve %s: %v", ap, err)
			}
			if !sleepCtx(ctx, l.every) {
				return
			}
		}
	}()
}

func (l *Listeners) setLive(ap netip.AddrPort, ln net.Listener, secure bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ln == nil {
		delete(l.live, ap)
	} else {
		l.live[ap] = liveListener{ln: ln, tls: secure}
	}
}

// sleepCtx waits d, or returns false once ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// listenTCP opens a plain TCP listener. Go listens with Multipath TCP by
// default wherever the kernel offers it, and the Beryl's vendor kernel
// (5.4 with an MPTCP backport, net.mptcp.enabled=1) accepts such a socket
// but never answers an ordinary TCP handshake on it: the port shows as
// LISTEN while every connection times out.
func listenTCP(ctx context.Context, ap netip.AddrPort) (net.Listener, error) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	return lc.Listen(ctx, "tcp", ap.String())
}

func (l *Listeners) allowHost(ap netip.AddrPort) {
	l.Hosts.Add(ap.String())
	if ap.Addr().IsLoopback() {
		l.Hosts.Add(net.JoinHostPort("localhost", strconv.Itoa(int(ap.Port()))))
	}
}
