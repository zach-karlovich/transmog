package checks

// acl-blocked: does the tailnet ACL stop the router reaching anything beyond
// NAS:32400 and the exit node?
//
// How Tailscale behaves: a packet the ACL denies is dropped silently, so a
// blocked connection TIMES OUT. A "connection refused" (TCP RST) means the
// packet reached the host, i.e. the ACL let it through and nothing happened
// to be listening. That is a warn, not a pass.
//
// Positive control: NAS:32400 (or, without Plex, the http service on a
// tailnet address that proves the path reaches home) must connect in the same run. If it does
// not, the tailnet path itself is broken and every timeout is meaningless,
// so the whole result is inconclusive.
//
// Default targets are services known to listen on our own gear (NAS SSH,
// SMB, NAS admin; exit node SSH). A real listener that times out is strong proof that
// the ACL, not an absent service, is doing the blocking.
//
// A host that is off also times out. So a target on a peer Tailscale lists
// as offline is not tested (it proves nothing either way), and a target on
// a host with a known-open port (a configured service) only counts as
// blocked when that port answers in the same run.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// aclDialTimeout is how long a blocked target gets before we call it
// dropped. Tailscale adds little latency, so 3s is generous.
const aclDialTimeout = 3 * time.Second

// Dialer is the subset of net.Dialer used, so tests can observe dials.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// ACLBlocked probes targets that the ACL must block.
type ACLBlocked struct {
	Net    Network
	Proof  Prover // required before probing subnet-routed targets
	Dialer Dialer
	// Control is a port on our own gear that must connect: NAS:32400, or
	// the anchor http service without Plex. Zero when there is neither.
	Control netip.AddrPort
	Targets []netip.AddrPort // must all be blocked
	Timeout time.Duration    // per dial; aclDialTimeout when zero
	// Offline returns tailnet addresses of peers Tailscale lists as offline
	// (router scope; nil elsewhere).
	Offline func(context.Context) map[netip.Addr]bool
	// HostControls maps a host to a port known to be open on it, proving
	// the host is up when one of its targets times out. Each is dialed only
	// after the same guard as a target.
	HostControls map[netip.Addr]netip.AddrPort
	// NoControl, when set, is why there is no Control although the config
	// names a candidate (one on the router cannot prove home).
	NoControl string
}

func (ACLBlocked) Info() Info {
	return Info{ID: "acl-blocked", Category: "tailnet", Scope: ScopeBoth, Needs: NeedsInternet}
}

// dialVerdict is the outcome of one dial.
type dialVerdict int

const (
	dialBlocked      dialVerdict = iota // timed out: dropped by the ACL
	dialConnected                       // reached a listener: ACL allows it
	dialRefused                         // RST: ACL allows it, nothing listening
	dialInconclusive                    // anything else, or the run deadline hit
	dialOffline                         // not tried: the host is offline
)

func (c ACLBlocked) Run(ctx context.Context) Outcome {
	if len(c.Targets) == 0 {
		return skipped("no ACL targets configured")
	}
	if !c.Control.IsValid() {
		if c.NoControl != "" {
			return skipped(c.NoControl)
		}
		return skipped("needs nas.host or an http service on a tailnet address with a pinned text: a port that must connect is the positive control for the ACL test")
	}

	gate := admit(ctx, c.Net, c.Proof, c.Control.Addr())
	if !gate.allowed {
		return skipped(gate.reason)
	}
	expected := fmt.Sprintf("%d/%d blocked", len(c.Targets), len(c.Targets))

	if v, err := c.dial(ctx, c.Control); v != dialConnected {
		return Outcome{Status: Warn, Value: "inconclusive", Expected: expected, Detail: joinDetail(
			fmt.Sprintf("positive control %s did not connect (%s), so blocked-looking results prove nothing", c.Control, errString(err)),
			gate.taint)}
	}

	var offline map[netip.Addr]bool
	if c.Offline != nil {
		offline = c.Offline(ctx)
	}
	// Each host with a known-open port is checked once, alongside.
	hostUp := map[netip.Addr]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for host, ctl := range c.HostControls {
		if g := admit(ctx, c.Net, c.Proof, host); !g.allowed {
			continue // the same guard refuses this host's targets below
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, _ := c.dial(ctx, ctl)
			mu.Lock()
			hostUp[host] = v == dialConnected
			mu.Unlock()
		}()
	}
	verdicts := make([]dialVerdict, len(c.Targets))
	errs := make([]error, len(c.Targets))
	for i, t := range c.Targets {
		if offline[t.Addr()] {
			verdicts[i] = dialOffline
			continue
		}
		if g := admit(ctx, c.Net, c.Proof, t.Addr()); !g.allowed {
			verdicts[i], errs[i] = dialInconclusive, errors.New(g.reason)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			verdicts[i], errs[i] = c.dial(ctx, t)
		}()
	}
	wg.Wait()
	for i, t := range c.Targets {
		up, known := hostUp[t.Addr()]
		if verdicts[i] == dialBlocked && known && !up {
			verdicts[i], errs[i] = dialInconclusive, fmt.Errorf("timed out, but %s did not answer on its known-open port either, so it may be off", t.Addr())
		}
	}

	return summarizeACL(c.Targets, verdicts, errs, expected, gate.taint)
}

// summarizeACL is pure so every combination is covered by table tests.
func summarizeACL(targets []netip.AddrPort, verdicts []dialVerdict, errs []error, expected, taint string) Outcome {
	var statuses []Status
	var lines []string
	blocked, offline := 0, 0
	for i, t := range targets {
		switch verdicts[i] {
		case dialOffline:
			offline++
			lines = append(lines, t.String()+" not tested: Tailscale lists the host as offline")
		case dialBlocked:
			blocked++
			statuses = append(statuses, Pass)
			lines = append(lines, t.String()+" blocked")
		case dialConnected:
			statuses = append(statuses, Fail)
			lines = append(lines, t.String()+" REACHABLE (ACL allows it)")
		case dialRefused:
			statuses = append(statuses, Warn)
			lines = append(lines, t.String()+" refused: the host answered, so the ACL permits this port")
		default:
			statuses = append(statuses, Warn)
			lines = append(lines, t.String()+" inconclusive: "+errString(errs[i]))
		}
	}
	tested := len(targets) - offline
	summary := "every target was dropped by the tailnet ACL"
	if blocked < tested {
		summary = fmt.Sprintf("%d of %d targets were not cleanly blocked", tested-blocked, tested)
	}
	value := fmt.Sprintf("%d/%d blocked", blocked, tested)
	if offline > 0 {
		value += fmt.Sprintf(", %d offline", offline)
	}
	status := Worst(statuses...)
	if tested == 0 {
		status, summary = Warn, "no target host was online, so the ACL could not be tested"
	}
	return Outcome{
		Status:   status,
		Value:    value,
		Expected: expected,
		Detail:   joinDetail(summary, strings.Join(lines, "; "), taint),
	}
}

// dial classifies one TCP connection attempt. A timeout only counts as
// "blocked" when it is our own per-dial timeout; if the run deadline
// expired instead, the result is inconclusive, never a pass.
func (c ACLBlocked) dial(parent context.Context, t netip.AddrPort) (dialVerdict, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = aclDialTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	conn, err := c.Dialer.DialContext(ctx, "tcp", t.String())
	switch {
	case err == nil:
		conn.Close()
		return dialConnected, nil
	case parent.Err() != nil:
		return dialInconclusive, errors.New("run deadline reached")
	case platform.IsConnRefused(err):
		return dialRefused, err
	case isTimeout(err):
		return dialBlocked, err
	}
	return dialInconclusive, err
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}
