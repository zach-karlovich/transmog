package checks

// clock: is this machine's clock right?
//
// The router has no battery-backed clock. With a wrong clock, TLS rejects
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
	"sort"
	"time"
)

const (
	clockWarn = time.Minute
	clockFail = 5 * time.Minute
)

// Clock compares the local clock with observers' Date headers, from the
// same round of requests egress-ipv4 makes.
type Clock struct {
	Round *ObserverRound
}

func (Clock) Info() Info {
	return Info{ID: "clock", Category: "connection", Scope: ScopeBoth, Needs: NeedsInternet, Impact: Health}
}

func (c Clock) Run(ctx context.Context) Outcome {
	const expected = "within 1 minute of 2 operators"
	seen := map[string]bool{}
	var skews []time.Duration
	certErrs := 0
	for _, o := range c.Round.Get(ctx) {
		var inv x509.CertificateInvalidError
		switch {
		case o.Err != nil && errors.As(o.Err, &inv) && inv.Reason == x509.Expired:
			certErrs++
		case !o.Date.IsZero() && !seen[o.Operator]:
			// Date has one-second resolution and marks some moment between
			// sending and receiving; compare with the midpoint.
			seen[o.Operator] = true
			skews = append(skews, o.Sent.Add(o.Got.Sub(o.Sent)/2).Sub(o.Date))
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
