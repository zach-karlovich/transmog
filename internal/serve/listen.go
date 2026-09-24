package serve

import (
	"context"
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
// refused, because on the router 0.0.0.0 includes the WAN interface.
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
// appear later, such as the Beryl's tailnet IP once Tailscale is up.
type Discover func() (addrs []netip.Addr, names []string)

// retryEvery is how often a failed bind or discovery is retried.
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

	mu    sync.Mutex
	bound map[netip.AddrPort]bool
	wg    sync.WaitGroup
}

// Run serves until ctx is done, then shuts the server down.
func (l *Listeners) Run(ctx context.Context, fixed []netip.AddrPort) {
	l.bound = map[netip.AddrPort]bool{}
	for _, ap := range fixed {
		l.start(ctx, ap)
	}
	if l.Discover != nil {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.discover(ctx)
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
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryEvery):
		}
	}
}

// start binds ap in the background unless it is already bound or invalid.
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
		logged := false
		for {
			ln, err := listenTCP(ctx, ap)
			if err == nil {
				l.allowHost(ap)
				log.Printf("transmog: serving http://%s", ap)
				if err := l.Server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("transmog: serve %s: %v", ap, err)
				}
				return
			}
			if !logged {
				log.Printf("transmog: listen %s: %v (retrying every %s)", ap, err, retryEvery)
				logged = true
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(retryEvery):
			}
		}
	}()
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
