package checks

// clock: is this machine's clock right?
//
// The Beryl has no battery-backed clock. With a wrong clock, TLS rejects
// valid certificates, so DNS over TLS to Quad9 and Tailscale's control
// connection fail, which looks like a network problem. The check reads the
// Date header from the egress observers (several operators, over HTTPS) and
// compares it with the local clock; a TLS error about certificate dates is
// reported as the likely cause.
//
// A pass proves: at least two operators' Date headers agree with the local
// clock within a minute (positive control: they came over verified TLS).

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

const (
	clockWarn = time.Minute
	clockFail = 5 * time.Minute
)

// Clock compares the local clock with observers' Date headers.
type Clock struct {
	Client    *http.Client
	Observers []config.Observer
	Now       func() time.Time // time.Now in production
}

func (Clock) Info() Info {
	return Info{ID: "clock", Category: "connection", Scope: ScopeBoth, Needs: NeedsInternet}
}

func (c Clock) Run(ctx context.Context) Outcome {
	const expected = "within 1 minute of 2 operators"
	type sample struct {
		op      string
		skew    time.Duration
		certErr bool
		err     error
	}
	samples := make([]sample, len(c.Observers))
	var wg sync.WaitGroup
	for i, o := range c.Observers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := sample{op: o.Operator}
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, o.URL, nil)
			if err != nil {
				s.err = err
				samples[i] = s
				return
			}
			req.Header.Set("User-Agent", UserAgent)
			sent := c.Now()
			resp, err := c.Client.Do(req)
			got := c.Now()
			if err != nil {
				var inv x509.CertificateInvalidError
				s.certErr = errors.As(err, &inv) && inv.Reason == x509.Expired
				s.err = err
				samples[i] = s
				return
			}
			resp.Body.Close()
			date, err := http.ParseTime(resp.Header.Get("Date"))
			if err != nil {
				s.err = fmt.Errorf("no Date header")
				samples[i] = s
				return
			}
			// Date has one-second resolution and marks some moment between
			// sending and receiving; compare with the midpoint.
			mid := sent.Add(got.Sub(sent) / 2)
			s.skew = mid.Sub(date)
			samples[i] = s
		}()
	}
	wg.Wait()

	seen := map[string]bool{}
	var skews []time.Duration
	certErrs := 0
	for _, s := range samples {
		switch {
		case s.certErr:
			certErrs++
		case s.err == nil && !seen[s.op]:
			seen[s.op] = true
			skews = append(skews, s.skew)
		}
	}
	if certErrs > 0 && len(skews) < minOperators {
		return Outcome{Status: Fail, Value: "clock wrong (TLS)", Expected: expected,
			Detail: fmt.Sprintf("%d operators' certificates look expired or not yet valid, which means this clock is off; DNS over TLS and Tailscale will fail until it is fixed", certErrs)}
	}
	if len(skews) < minOperators {
		return Outcome{Status: Warn, Value: "unmeasured", Expected: expected,
			Detail: fmt.Sprintf("only %d operators answered with a date", len(skews))}
	}
	sort.Slice(skews, func(i, j int) bool { return skews[i] < skews[j] })
	median := skews[len(skews)/2]
	abs := median
	if abs < 0 {
		abs = -abs
	}
	value := "in sync"
	if abs >= 2*time.Second {
		dir := "ahead"
		if median < 0 {
			dir = "behind"
		}
		value = fmt.Sprintf("%s %s", abs.Round(time.Second), dir)
	}
	detail := fmt.Sprintf("median offset %s across %d operators", median.Round(100*time.Millisecond), len(skews))
	switch {
	case abs > clockFail:
		return Outcome{Status: Fail, Value: value, Expected: expected,
			Detail: detail + "; TLS certificates and DNS over TLS break when the clock is this far off"}
	case abs > clockWarn:
		return Outcome{Status: Warn, Value: value, Expected: expected, Detail: detail}
	}
	return Outcome{Status: Pass, Value: value, Expected: expected, Detail: detail}
}
