package checks

// dns-reliability: does the router's resolver answer every query, quickly,
// including when many arrive at once?
//
// Two measurements against the router's DNS (on a client this is the LAN
// path; GL redirects LAN port 53 to AdGuard. On the router it is dnsmasq
// forwarding to AdGuard over loopback):
//   - burst: many distinct queries sent at once, as a phone opening an app
//     or a transmog run does. A query with no reply at all is a silent drop
//     (seen live: AdGuard's default ratelimit of 20 q/s per /24 drops the
//     excess, so the whole LAN shares 20 q/s). Apps see a stall, then
//     "network error".
//   - upstream: a short series of names nobody has cached, spaced out, so
//     each one travels to the upstream resolver. SERVFAIL here is an upstream
//     failure passed straight to the app (seen live: Quad9 DoT closing
//     connections, with a single upstream and no fallback).
//
// Raw packets are used instead of net.Resolver so that a dropped query, a
// SERVFAIL and a slow answer stay distinguishable.
//
// A pass proves: every burst query and every upstream query got a
// NOERROR or NXDOMAIN reply, and uncached answers were not slow. The positive
// control is the answers themselves: a resolver that answers nothing fails.
//
// A pass does NOT prove: reliability over hours. It is a sample per run;
// the history on the status page shows the rate over time.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNSExchange sends one A query for name and returns the reply's RCode. An
// error means no usable reply arrived (timeout, network error).
type DNSExchange func(ctx context.Context, name string) (dnsmessage.RCode, error)

// DNSReliability measures drops, upstream errors and latency on the router's
// resolver.
type DNSReliability struct {
	Net      Network
	Exchange DNSExchange
	// BurstNames are sent all at once. They should be distinct real names.
	BurstNames []string
	// Upstream is how many uncached names are queried one after another.
	Upstream    int
	UpstreamGap time.Duration
	// UpstreamSuffix is the zone the random uncached labels live under.
	UpstreamSuffix string
	// Delay lets the other DNS checks finish first, so a rate limit tripped
	// by the burst only shows up here.
	Delay time.Duration
}

// Default load for the burst: about what one transmog run or a phone waking
// up sends, and above AdGuard's default limit of 20 q/s.
var DefaultBurstNames = func() []string {
	base := []string{"google.com", "apple.com", "icloud.com", "googleapis.com", "gstatic.com", "youtube.com",
		"netflix.com", "amazon.com", "microsoft.com", "wikipedia.org", "github.com", "cloudflare.com",
		"facebook.com", "instagram.com", "whatsapp.net", "spotify.com", "akamaihd.net", "fastly.net",
		"mozilla.org", "yahoo.com"}
	var out []string
	for _, b := range base {
		out = append(out, b, "www."+b)
	}
	return out
}()

const (
	// slowUncached is when an uncached answer counts as slow. Through the exit
	// node a healthy DoT upstream answers uncached names in about 100-200 ms.
	slowUncached = 800 * time.Millisecond
	// upstreamFailLimit is how many upstream errors turn a warn into a fail.
	upstreamFailLimit = 3
	// upstreamReserve is the run time left below which no further upstream
	// query is started: one dropped query plus room to report.
	upstreamReserve = 2500 * time.Millisecond
)

func (DNSReliability) Info() Info {
	return Info{ID: "dns-reliability", Category: "dns", Scope: ScopeBoth, Needs: NeedsInternet, Impact: Health}
}

// dnsSample is one query's outcome.
type dnsSample struct {
	rcode dnsmessage.RCode
	err   error
	rtt   time.Duration
}

func (s dnsSample) ok() bool {
	return s.err == nil && (s.rcode == dnsmessage.RCodeSuccess || s.rcode == dnsmessage.RCodeNameError)
}

func (c DNSReliability) Run(ctx context.Context) Outcome {
	if !c.Net.OnRouter && !c.Net.OnRouterLAN() {
		return skipped("not on the router's LAN")
	}
	if c.Net.RouterGuessed {
		return skipped("router_lan_ip is not set, so the gateway is not known to be your router; it is not load-tested")
	}
	expected := "no drops, no SERVFAIL, uncached answers under " + slowUncached.String()
	if c.Delay > 0 {
		select {
		case <-time.After(c.Delay):
		case <-ctx.Done():
			return Outcome{Status: Warn, Expected: expected, Detail: "run ended before the measurement started"}
		}
	}

	burst := c.burst(ctx)
	upstream := c.upstream(ctx)

	bDrop, bErr, bOK := tallyDNS(burst)
	uDrop, uErr, uOK := tallyDNS(upstream)
	var rtts []time.Duration
	for _, s := range upstream {
		if s.ok() {
			rtts = append(rtts, s.rtt)
		}
	}
	p50, p90 := percentile(rtts, 50), percentile(rtts, 90)

	value := fmt.Sprintf("burst %d/%d, upstream %d/%d", bOK, len(burst), uOK, len(upstream))
	if len(rtts) > 0 {
		value += fmt.Sprintf(", p90 %dms", p90.Milliseconds())
	}
	metrics := map[string]float64{
		"burst_dropped":   float64(bDrop),
		"upstream_failed": float64(uDrop + uErr),
		"upstream_p50_ms": float64(p50.Milliseconds()),
		"upstream_p90_ms": float64(p90.Milliseconds()),
	}

	if bOK == 0 && uOK == 0 {
		return Outcome{Status: Fail, Value: value, Expected: expected, Metrics: metrics,
			Detail: "the router's resolver answered none of the queries: " + firstErr(burst, upstream)}
	}

	var problems []string
	status := Pass
	if bDrop > 0 {
		status = Fail
		problems = append(problems, fmt.Sprintf(
			"%d of %d queries sent at once got no reply at all: the resolver silently drops queries under load "+
				"(AdGuard's ratelimit is the usual cause; apps stall, then report a network error)", bDrop, len(burst)))
	}
	if bErr > 0 {
		status = Worst(status, Warn)
		problems = append(problems, fmt.Sprintf("%d of %d burst queries got an error reply (%s)", bErr, len(burst), rcodes(burst)))
	}
	if uDrop > 0 {
		status = Fail
		problems = append(problems, fmt.Sprintf("%d of %d uncached queries got no reply", uDrop, len(upstream)))
	}
	if uErr > 0 {
		s := Warn
		if uErr+uDrop >= upstreamFailLimit {
			s = Fail
		}
		status = Worst(status, s)
		problems = append(problems, fmt.Sprintf(
			"%d of %d uncached queries got %s: the upstream failed and the app gets an immediate error "+
				"(a second upstream or fallback in AdGuard avoids this)", uErr, len(upstream), rcodes(upstream)))
	}
	if len(rtts) > 0 && p90 > slowUncached {
		status = Worst(status, Warn)
		problems = append(problems, fmt.Sprintf("uncached answers are slow: p50 %dms, p90 %dms", p50.Milliseconds(), p90.Milliseconds()))
	}

	if status == Pass {
		return Outcome{Status: Pass, Value: value, Expected: expected, Metrics: metrics, Detail: fmt.Sprintf(
			"all %d queries sent at once answered; %d uncached names answered by the upstream, p50 %dms p90 %dms",
			len(burst), len(upstream), p50.Milliseconds(), p90.Milliseconds())}
	}
	return Outcome{Status: status, Value: value, Expected: expected, Metrics: metrics, Detail: strings.Join(problems, "; ")}
}

// burst sends every burst name at once.
func (c DNSReliability) burst(ctx context.Context) []dnsSample {
	out := make([]dnsSample, len(c.BurstNames))
	var wg sync.WaitGroup
	for i, name := range c.BurstNames {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = c.one(ctx, name)
		}()
	}
	wg.Wait()
	return out
}

// upstream queries fresh random names one at a time. It stops early once
// the verdict is a fail, or when the run deadline could not wait out another
// dropped query, so a dead resolver cannot turn the check into "timed out".
func (c DNSReliability) upstream(ctx context.Context) []dnsSample {
	var out []dnsSample
	bad := 0
	for i := 0; i < c.Upstream && bad < upstreamFailLimit && ctx.Err() == nil; i++ {
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < upstreamReserve {
			break
		}
		if i > 0 && c.UpstreamGap > 0 {
			select {
			case <-time.After(c.UpstreamGap):
			case <-ctx.Done():
				return out
			}
		}
		s := c.one(ctx, randomLabel()+"."+c.UpstreamSuffix)
		if !s.ok() {
			bad++
		}
		out = append(out, s)
	}
	return out
}

func (c DNSReliability) one(ctx context.Context, name string) dnsSample {
	began := time.Now()
	rc, err := c.Exchange(ctx, name)
	return dnsSample{rcode: rc, err: err, rtt: time.Since(began)}
}

// tallyDNS splits samples into no reply, error reply and good reply.
func tallyDNS(samples []dnsSample) (dropped, errored, ok int) {
	for _, s := range samples {
		switch {
		case s.err != nil:
			dropped++
		case s.ok():
			ok++
		default:
			errored++
		}
	}
	return
}

// rcodes names the error replies, e.g. "SERVFAIL x2".
func rcodes(samples []dnsSample) string {
	counts := map[string]int{}
	var order []string
	for _, s := range samples {
		if s.err == nil && !s.ok() {
			name := strings.TrimPrefix(s.rcode.String(), "RCode")
			if name == "ServerFailure" {
				name = "SERVFAIL"
			}
			if counts[name] == 0 {
				order = append(order, name)
			}
			counts[name]++
		}
	}
	var parts []string
	for _, n := range order {
		parts = append(parts, fmt.Sprintf("%s x%d", n, counts[n]))
	}
	return strings.Join(parts, ", ")
}

func firstErr(groups ...[]dnsSample) string {
	for _, g := range groups {
		for _, s := range g {
			if s.err != nil {
				return s.err.Error()
			}
		}
	}
	return "error replies only"
}

func percentile(d []time.Duration, p int) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := slices.Clone(d)
	slices.Sort(s)
	i := (len(s)*p + 99) / 100
	return s[max(i-1, 0)]
}

func randomLabel() string {
	b := make([]byte, 6)
	rand.Read(b)
	return "tm-" + hex.EncodeToString(b)
}

// errNoReply is returned when the deadline passes without a matching reply.
var errNoReply = errors.New("no reply")

// UDPExchange returns a DNSExchange that sends plain UDP queries to server,
// waiting at most timeout for each reply.
func UDPExchange(server netip.AddrPort, timeout time.Duration) DNSExchange {
	return func(ctx context.Context, name string) (dnsmessage.RCode, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var d net.Dialer
		conn, err := d.DialContext(ctx, "udp", server.String())
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)

		qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
		if err != nil {
			return 0, err
		}
		var idb [2]byte
		rand.Read(idb[:])
		id := uint16(idb[0])<<8 | uint16(idb[1])
		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}
		packed, err := msg.Pack()
		if err != nil {
			return 0, err
		}
		if _, err := conn.Write(packed); err != nil {
			return 0, err
		}
		buf := make([]byte, 1500)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					return 0, fmt.Errorf("%w within %s", errNoReply, timeout)
				}
				return 0, err
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil || h.ID != id || !h.Response {
				continue // stray or malformed packet: keep waiting
			}
			return h.RCode, nil
		}
	}
}
