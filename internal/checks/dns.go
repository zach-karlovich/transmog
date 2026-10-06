package checks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Resolver is the subset of *net.Resolver the DNS checks use, so tests can
// substitute fakes.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// dnsTimeout bounds a single lookup.
const dnsTimeout = 2 * time.Second

// NewDirectResolver returns a resolver that sends every query to server
// (normally the router on port 53), bypassing the system resolver
// configuration. It is used to ask the router's AdGuard directly and compare
// with what the system resolver answers.
func NewDirectResolver(server netip.AddrPort) *net.Resolver {
	return NewDirectResolverControl(server, nil)
}

// NewDirectResolverControl is NewDirectResolver with a socket control, for
// example a firewall mark that sends the queries out of the WAN.
func NewDirectResolverControl(server netip.AddrPort, control func(network, address string, c syscall.RawConn) error) *net.Resolver {
	target := server.String()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: dnsTimeout, Control: control}
			return d.DialContext(ctx, network, target) // network is udp, or tcp on truncation
		},
	}
}

// answerKind classifies the answer for a domain.
type answerKind int

const (
	answerError   answerKind = iota // lookup failed for another reason: inconclusive
	answerBlocked                   // NXDOMAIN or only 0.0.0.0 / ::
	answerReal                      // at least one routable address
)

// classifyAnswer turns a LookupHost result into an answerKind.
func classifyAnswer(addrs []string, err error) answerKind {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return answerBlocked
	}
	if err != nil {
		return answerError
	}
	for _, s := range addrs {
		a, perr := netip.ParseAddr(s)
		if perr == nil && !a.IsUnspecified() {
			return answerReal
		}
	}
	if len(addrs) == 0 {
		return answerError
	}
	return answerBlocked
}

// lookup runs LookupHost with the per-lookup timeout.
func lookup(ctx context.Context, r Resolver, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	return r.LookupHost(ctx, host)
}
