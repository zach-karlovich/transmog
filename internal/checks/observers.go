package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// minOperators is how many distinct operators must report the same public IP
// before we trust it. One operator could be wrong, down or lying.
const minOperators = 2

// Observation is one observer's answer about our public IP.
type Observation struct {
	Operator string
	Host     string // observer host only, never the full URL
	Addr     netip.Addr
	Err      error
	// Local is the address on this machine that the request left from. A
	// computer uses it to tie an answer to the tunnel (Paths); the router
	// does not read it.
	Local netip.Addr
	// Date is the response's Date header, and Sent/Got bracket the request
	// on the local clock (for the clock check). Date is zero when absent.
	Date, Sent, Got time.Time
}

// ObserverRound queries the IPv4 observers once per run and shares the
// answers: egress-ipv4 reads the addresses, clock reads the Date headers.
// One round instead of two saves a third of a run's traffic.
type ObserverRound struct {
	Client    *http.Client // must dial tcp4
	Observers []config.Observer
	Now       func() time.Time // time.Now when nil

	once sync.Once
	obs  []Observation
}

// Get runs the round on first use and returns its observations.
func (r *ObserverRound) Get(ctx context.Context) []Observation {
	r.once.Do(func() {
		now := r.Now
		if now == nil {
			now = time.Now
		}
		r.obs = observeTimed(ctx, r.Client, r.Observers, false, now)
	})
	return r.obs
}

// observe queries every observer concurrently. The client's dialer pins the
// address family; wantV6 selects which family a valid answer must have.
func observe(ctx context.Context, client *http.Client, observers []config.Observer, wantV6 bool) []Observation {
	return observeTimed(ctx, client, observers, wantV6, time.Now)
}

func observeTimed(ctx context.Context, client *http.Client, observers []config.Observer, wantV6 bool, now func() time.Time) []Observation {
	results := make([]Observation, len(observers))
	var wg sync.WaitGroup
	for i, o := range observers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = observeOne(ctx, client, o, wantV6, now)
		}()
	}
	wg.Wait()
	return results
}

func observeOne(ctx context.Context, client *http.Client, o config.Observer, wantV6 bool, now func() time.Time) Observation {
	obs := Observation{Operator: o.Operator, Host: hostOf(o.URL), Sent: now()}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		obs.Local = localOf(info.Conn.LocalAddr())
	}})
	body, header, err := getSmallHeader(ctx, client, o.URL)
	obs.Got = now()
	if header != nil {
		if d, derr := http.ParseTime(header.Get("Date")); derr == nil {
			obs.Date = d
		}
	}
	if err != nil {
		obs.Err = err
		return obs
	}
	addr, err := parseObservedIP(body, o.Format)
	if err != nil {
		obs.Err = err
		return obs
	}
	switch {
	case addr.Is6() != wantV6:
		obs.Err = fmt.Errorf("answered with the wrong address family (%s)", addr)
	case !config.IsPublic(addr):
		obs.Err = fmt.Errorf("answered with a non-public address (%s)", addr)
	default:
		obs.Addr = addr
	}
	return obs
}

// localOf is the IP address of a connection's local end.
func localOf(a net.Addr) netip.Addr {
	var ap netip.AddrPort
	switch a := a.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	}
	return ap.Addr().Unmap().WithZone("")
}

// parseObservedIP extracts the IP from an observer response. "text" bodies
// are just the address; "trace" bodies are Cloudflare's key=value lines.
func parseObservedIP(body []byte, format string) (netip.Addr, error) {
	text := strings.TrimSpace(string(body))
	if format == "trace" {
		text = ""
		for _, line := range strings.Split(string(body), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
				text = v
				break
			}
		}
		if text == "" {
			return netip.Addr{}, errors.New("no ip= line in trace response")
		}
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("response is not an IP address")
	}
	return addr.Unmap(), nil
}

// tally groups valid observations by address, counting distinct operators.
func tally(obs []Observation) map[netip.Addr][]string {
	votes := map[netip.Addr][]string{}
	for _, o := range obs {
		if o.Err != nil {
			continue
		}
		if !slices.Contains(votes[o.Addr], o.Operator) {
			votes[o.Addr] = append(votes[o.Addr], o.Operator)
		}
	}
	return votes
}

// consensus is the outcome of a tally.
type consensus struct {
	addr   netip.Addr // valid only when ok
	ok     bool
	reason string // why there is no consensus, when !ok
}

// agree decides whether the observations reached a trustworthy consensus:
// exactly one address, reported by at least minOperators operators.
func agree(obs []Observation) consensus {
	votes := tally(obs)
	switch {
	case len(votes) == 0:
		return consensus{reason: "no observer returned a usable answer"}
	case len(votes) > 1:
		return consensus{reason: "observers disagree (" + formatVotes(votes) + "); traffic may be leaving by more than one path"}
	}
	var addr netip.Addr
	var ops []string
	for a, o := range votes { // exactly one entry
		addr, ops = a, o
	}
	if len(ops) < minOperators {
		return consensus{reason: fmt.Sprintf("only %d operator answered (%s says %s); need %d to agree",
			len(ops), ops[0], addr, minOperators)}
	}
	return consensus{addr: addr, ok: true}
}

// describeObservations renders every answer for the detail field, e.g.
// "www.cloudflare.com: 203.0.113.9, api.ipify.org: i/o timeout". Commas, not
// semicolons: "; " separates detail clauses, which the UI shows as lines.
func describeObservations(obs []Observation) string {
	parts := make([]string, 0, len(obs))
	for _, o := range obs {
		if o.Err != nil {
			parts = append(parts, fmt.Sprintf("%s: %s", o.Host, shortErr(o.Err)))
		} else {
			parts = append(parts, fmt.Sprintf("%s: %s", o.Host, o.Addr))
		}
	}
	return strings.Join(parts, ", ")
}

func formatVotes(votes map[netip.Addr][]string) string {
	parts := make([]string, 0, len(votes))
	for addr, ops := range votes {
		parts = append(parts, fmt.Sprintf("%s from %s", addr, strings.Join(ops, "+")))
	}
	sort.Strings(parts)
	return strings.Join(parts, " vs ")
}

// shortErr trims wrapped network errors to their last, most specific part.
// A timeout is said in two words, whatever the library calls it.
func shortErr(err error) string {
	var timeout interface{ Timeout() bool }
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return "timed out"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		return s[i+2:]
	}
	return s
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "invalid-url"
	}
	return u.Host
}

// Consensus returns the public IPv4 address the observers agree on, for
// `transmog setup`.
func (r *ObserverRound) Consensus(ctx context.Context) (netip.Addr, error) {
	c := agree(r.Get(ctx))
	if !c.ok {
		return netip.Addr{}, errors.New(c.reason)
	}
	return c.addr, nil
}
