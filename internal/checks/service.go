package checks

// svc-<name>: the user's own gear, one check per configured service.
//
// Four probes (see config.Service): ping, tcp, http and blocked. Each one
// goes through the same gate as the Plex checks: the routing guard, then
// proof that the path reaches home. Without that proof a tailnet address is
// just carrier-grade NAT space, and a probe could land on someone else's
// machine. When there is no Plex server, the first http service with a
// pinned "contains" text is the proof (ServiceProof); probing it is the one
// request allowed before the proof.
//
// Nothing fails silently: a probe the gate refuses is a skip with the
// reason, and a blocked probe whose positive control does not connect is
// inconclusive (warn), never a pass.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// serviceTimeout bounds one probe; timeouts are ours, not configurable.
const serviceTimeout = 5 * time.Second

// Service probes one configured service.
type Service struct {
	Net    Network
	Proof  Prover         // proves the path reaches home
	Spec   config.Service // validated by config.Load
	Anchor *ServiceProof  // set when this service is the proof itself
	Client *http.Client   // for http probes
	Dialer Dialer         // for tcp and blocked probes
	// Control is a reachable tcp/http port on the same host, for blocked
	// probes (and the ping TCP fallback). Zero when there is none.
	Control netip.AddrPort
	Ping    func(context.Context, netip.Addr, int) (platform.PingResult, error)
	Timeout time.Duration // per dial; serviceTimeout (aclDialTimeout for blocked targets) when zero
	// Source, when set, is the address tcp, http and blocked probes are sent
	// from: on the router, its LAN address, so a pass means devices on its
	// Wi-Fi get through too, not only the router itself. Client and Dialer
	// must already use it.
	Source netip.Addr
	// RouterClient and RouterDialer send from the router's own address.
	// When a probe from Source fails, one retry through them tells "the
	// service is down" apart from "the service cannot answer the LAN".
	RouterClient *http.Client
	RouterDialer Dialer
}

func (c Service) timeout(def time.Duration) time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return def
}

// ServiceID is the check ID for a configured service.
func ServiceID(name string) string { return "svc-" + name }

func (c Service) Info() Info {
	// A service being down is health; one the ACL must block being
	// reachable is protection.
	impact := Health
	if c.Spec.Probe == config.ProbeBlocked {
		impact = Protection
	}
	return Info{ID: ServiceID(c.Spec.Name), Category: "tailnet", Scope: ScopeBoth, Needs: NeedsInternet, Impact: impact}
}

func (c Service) Run(ctx context.Context) Outcome {
	s := c.Spec
	target := s.Addr.String()
	if s.Port != 0 {
		target = netip.AddrPortFrom(s.Addr, uint16(s.Port)).String()
	}

	var gate probeGate
	if c.Anchor != nil {
		// The proof's own request: only the routing guard applies.
		gate = c.Net.guardOwnGear(s.Addr)
	} else {
		gate = admit(ctx, c.Net, c.Proof, s.Addr)
	}
	if !gate.allowed {
		return skipped(gate.reason)
	}

	var out Outcome
	switch s.Probe {
	case config.ProbePing:
		out = c.ping(ctx)
	case config.ProbeTCP:
		out = c.tcp(ctx, target)
	case config.ProbeHTTP:
		out = c.http(ctx)
	case config.ProbeBlocked:
		out = c.blocked(ctx, target)
	default:
		return Outcome{Status: Warn, Value: "unknown probe", Detail: "probe " + s.Probe + " is not supported"}
	}
	if c.Source.IsValid() && s.Probe != config.ProbePing {
		if out.Status == Fail && (s.Probe == config.ProbeTCP || s.Probe == config.ProbeHTTP) && c.RouterClient != nil && c.RouterDialer != nil {
			direct := c
			direct.Source, direct.Client, direct.Dialer, direct.Anchor = netip.Addr{}, c.RouterClient, c.RouterDialer, nil
			var again Outcome
			if s.Probe == config.ProbeTCP {
				again = direct.tcp(ctx, target)
			} else {
				again = direct.http(ctx)
			}
			if again.Status == Pass {
				out.Value = "router only"
				out.Detail = fmt.Sprintf("the router itself reaches %s, but a request from its LAN (%s) gets no answer: "+
					"%s cannot route replies back to the router's LAN. Fix: masquerade LAN traffic to the tailnet on the "+
					"router, or accept routes on that host", target, c.Source, s.Host)
				return out
			}
		}
		out.Detail = joinDetail(out.Detail, "sent from "+c.Source.String()+", as devices on the router's LAN are")
	}
	out.Detail = joinDetail(out.Detail, gate.taint)
	return out
}

func (c Service) ping(ctx context.Context) Outcome {
	res, err := c.Ping(ctx, c.Spec.Addr, int(c.Control.Port()))
	if err != nil {
		return Outcome{Status: Warn, Value: "no reply (" + string(res.Method) + ")", Expected: "reply",
			Detail: "no reply: " + err.Error() + "; the ACL may filter ICMP"}
	}
	return Outcome{Status: Pass, Value: fmt.Sprintf("%v (%s)", res.RTT.Round(time.Millisecond), res.Method),
		Expected: "reply", Detail: c.Spec.Host + " answered"}
}

func (c Service) tcp(ctx context.Context, target string) Outcome {
	start := time.Now()
	v, err := dialOnce(ctx, c.Dialer, target, c.timeout(serviceTimeout))
	switch v {
	case dialConnected:
		return Outcome{Status: Pass, Value: fmt.Sprintf("open, %v", time.Since(start).Round(time.Millisecond)),
			Expected: "open", Detail: target + " accepted a connection"}
	case dialRefused:
		return Outcome{Status: Fail, Value: "refused", Expected: "open",
			Detail: target + " refused: the host is reachable but nothing listens on that port"}
	case dialBlocked:
		return Outcome{Status: Fail, Value: "timed out", Expected: "open",
			Detail: target + " did not answer: the tailnet ACL may not allow it, or the host is down"}
	}
	return Outcome{Status: Warn, Value: "inconclusive", Expected: "open", Detail: target + ": " + errString(err)}
}

func (c Service) http(ctx context.Context) Outcome {
	expected := fmt.Sprintf("%d", c.Spec.Status)
	if c.Spec.Contains != "" {
		expected += fmt.Sprintf(", body contains %q", c.Spec.Contains)
	}
	var status int
	var body []byte
	var err error
	if c.Anchor != nil {
		status, body, err = c.Anchor.fetch(ctx)
	} else {
		status, body, err = fetchService(ctx, c.Client, serviceURL(c.Spec))
	}
	if err != nil {
		return Outcome{Status: Fail, Value: "unreachable", Expected: expected, Detail: serviceURL(c.Spec) + ": " + err.Error()}
	}
	value := fmt.Sprintf("%d", status)
	switch {
	case status != c.Spec.Status:
		return Outcome{Status: Fail, Value: value, Expected: expected,
			Detail: fmt.Sprintf("%s answered %d, not %d", serviceURL(c.Spec), status, c.Spec.Status)}
	case c.Spec.Contains != "" && !strings.Contains(string(body), c.Spec.Contains):
		return Outcome{Status: Fail, Value: value + ", text missing", Expected: expected,
			Detail: fmt.Sprintf("the first %d bytes do not contain %q: something else answers at this address", maxSmallBody, c.Spec.Contains)}
	}
	detail := serviceURL(c.Spec) + " answered as expected"
	if c.Anchor != nil {
		detail += "; this service proves the path reaches home for the other probes"
	}
	return Outcome{Status: Pass, Value: value, Expected: expected, Detail: detail}
}

func (c Service) blocked(ctx context.Context, target string) Outcome {
	expected := "blocked (timeout)"
	if !c.Control.IsValid() {
		return skipped("no tcp or http service on this host to act as the positive control")
	}
	if v, err := dialOnce(ctx, c.Dialer, c.Control.String(), c.timeout(serviceTimeout)); v != dialConnected {
		return Outcome{Status: Warn, Value: "inconclusive", Expected: expected, Detail: fmt.Sprintf(
			"positive control %s did not connect (%s), so a timeout here would prove nothing", c.Control, errString(err))}
	}
	v, err := dialOnce(ctx, c.Dialer, target, c.timeout(aclDialTimeout))
	switch v {
	case dialBlocked:
		return Outcome{Status: Pass, Value: "blocked", Expected: expected,
			Detail: target + " was dropped while " + c.Control.String() + " connected"}
	case dialConnected:
		return Outcome{Status: Fail, Value: "REACHABLE", Expected: expected, Detail: target + " accepted a connection: the ACL allows it"}
	case dialRefused:
		return Outcome{Status: Warn, Value: "refused", Expected: expected,
			Detail: target + " refused: the host answered, so the ACL permits this port"}
	}
	return Outcome{Status: Warn, Value: "inconclusive", Expected: expected, Detail: target + ": " + errString(err)}
}

// dialOnce classifies one TCP connection attempt, like ACLBlocked.dial.
func dialOnce(parent context.Context, d Dialer, target string, timeout time.Duration) (dialVerdict, error) {
	c := ACLBlocked{Dialer: d, Timeout: timeout}
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return dialInconclusive, err
	}
	return c.dial(parent, ap)
}

func serviceURL(s config.Service) string {
	scheme := "http"
	if s.HTTPS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%s", scheme, netip.AddrPortFrom(s.Addr, uint16(s.Port)), s.Path)
}

// fetchService GETs url and returns the status and at most the first
// maxSmallBody bytes. Unlike getSmall, any status and a longer body are
// fine: the service decides what it expects.
func fetchService(ctx context.Context, client *http.Client, url string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSmallBody))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// ServiceProof proves the path reaches home with a user's own http service:
// the configured status and pinned text must come back. It fetches once per
// run; the anchor's own check reports the same fetch.
type ServiceProof struct {
	Client *http.Client
	Spec   config.Service

	once   sync.Once
	status int
	body   []byte
	err    error
}

func (p *ServiceProof) fetch(ctx context.Context) (int, []byte, error) {
	p.once.Do(func() {
		p.status, p.body, p.err = fetchService(ctx, p.Client, serviceURL(p.Spec))
	})
	return p.status, p.body, p.err
}

// Verify succeeds only if the anchor answered with its status and text.
func (p *ServiceProof) Verify(ctx context.Context) error {
	if p.Spec.Contains == "" {
		return errors.New("no service pins a text that proves the path reaches home")
	}
	status, body, err := p.fetch(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("%s did not answer: %w", p.Spec.Name, err)
	case status != p.Spec.Status || !strings.Contains(string(body), p.Spec.Contains):
		return fmt.Errorf("%s answered, but not with its pinned status and text", p.Spec.Name)
	}
	return nil
}
