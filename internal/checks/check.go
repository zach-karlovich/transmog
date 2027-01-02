// Package checks defines the check contract, the runner that executes checks
// concurrently, and every v0 check.
//
// A check answers one narrow question about the privacy or security posture
// of the travel setup and reports pass, warn, fail or skip with evidence.
// A pass must always be backed by a positive control: if the check cannot
// prove its own measurement worked, it reports warn ("inconclusive"), never
// pass.
package checks

import "context"

// Status is the verdict of a single check.
type Status string

const (
	Pass Status = "pass"
	Warn Status = "warn"
	Fail Status = "fail"
	Skip Status = "skip"
)

// severity orders statuses so the worst of several can be picked.
var severity = map[Status]int{Skip: 0, Pass: 1, Warn: 2, Fail: 3}

// Worst returns the most severe of the given statuses (Skip if none).
func Worst(statuses ...Status) Status {
	worst := Skip
	for _, s := range statuses {
		if severity[s] > severity[worst] {
			worst = s
		}
	}
	return worst
}

// Scope says where a check produces meaningful results.
type Scope string

const (
	// ScopeClient checks only make sense on a device on the router's LAN.
	ScopeClient Scope = "client"
	// ScopeRouter checks only make sense on the router itself.
	ScopeRouter Scope = "router"
	// ScopeBoth checks are valid on the router and on a device on its LAN.
	ScopeBoth Scope = "both"
	// ScopeComputer is a computer judged on its own, with no travel router
	// in the picture (computer.go). Its checks are wrapped with Here.
	ScopeComputer Scope = "computer"
)

// Allows reports whether a check declared with scope s may run where the
// tool is currently running (here is ScopeClient, ScopeRouter or
// ScopeComputer). ScopeBoth means the router and its LAN: on a computer of
// its own a check runs only when it is made for it, or wrapped with Here.
func (s Scope) Allows(here Scope) bool {
	return s == here || (s == ScopeBoth && here != ScopeComputer)
}

// Info is the static identity of a check.
type Info struct {
	ID       string
	Category string
	Scope    Scope
	// Needs is NeedsInternet for checks that cannot say anything useful
	// while a captive portal (or no uplink) blocks the internet; the run
	// skips them instantly instead of letting them time out.
	Needs string
	// Impact is Health for checks whose failure hurts availability or
	// comfort but not protection; empty means Protection. An Outcome may
	// override it (one check can find both kinds of problem).
	Impact Impact
}

// Impact says what a problem found by a check puts at risk. Only
// protection problems decide the headline; health problems are listed in
// their own block, so a sleeping NAS never reads as an insecure network.
type Impact string

const (
	Protection Impact = "protection" // the default (also when empty): the network may be insecure
	Health     Impact = "health"
)

// NeedsInternet marks checks that depend on a working uplink.
const NeedsInternet = "internet"

// Outcome is what a check measured. The runner wraps it into a Result.
type Outcome struct {
	Status   Status
	Value    string // what was observed
	Expected string // what a pass requires
	Detail   string // evidence, reasons and known limitations
	// Metrics are optional measurements (for example "down_mbps") for
	// charting history. Value stays the human-readable form.
	Metrics map[string]float64
	// Impact overrides Info.Impact for this outcome when set.
	Impact Impact
	// Fix, when set, is the setting and value that resolve the problem;
	// Settings offers it to the admin (see Suggestions).
	Fix *Fix
}

// Fix is one config setting a result can be resolved with.
type Fix struct {
	Key   string `json:"key"`             // config path, e.g. "home_ip"
	Value string `json:"value,omitempty"` // the detected value; masked on the page like any address
	Why   string `json:"why"`             // one line for Settings
}

// Suggestion is a Fix and the check that found it.
type Suggestion struct {
	Fix
	From string `json:"from"`
}

// Suggestions lists the fixes a report found, one per setting, in report
// order: the report's own fixes first, then each check's. Taken from the
// report before public addresses are masked.
func Suggestions(r Report) []Suggestion {
	var out []Suggestion
	seen := map[string]bool{}
	add := func(f *Fix, from string) {
		if f == nil || f.Value == "" || seen[f.Key] {
			return
		}
		seen[f.Key] = true
		out = append(out, Suggestion{Fix: *f, From: from})
	}
	for i := range r.Fixes {
		add(&r.Fixes[i], "router")
	}
	for _, res := range r.Results {
		add(res.Fix, res.ID)
	}
	return out
}

// Check is implemented by every check.
//
// Run must honor ctx cancellation and must not panic. It returns an Outcome
// even on error; errors become Warn or Fail with the reason in Detail.
type Check interface {
	Info() Info
	Run(ctx context.Context) Outcome
}

// Result is the serialized form of one check run. Field names are part of
// the JSON contract described in CLAUDE.md.
type Result struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	Scope      Scope  `json:"scope"`
	Status     Status `json:"status"`
	Value      string `json:"value"`
	Expected   string `json:"expected"`
	Detail     string `json:"detail"`
	DurationMS int64  `json:"duration_ms"`
	// Metrics is an optional addition to the CLAUDE.md contract.
	Metrics map[string]float64 `json:"metrics,omitempty"`
	// Impact is "health" for problems that do not make the network
	// insecure, "protection" (or omitted) otherwise.
	Impact Impact `json:"impact,omitempty"`
	Fix    *Fix   `json:"fix,omitempty"`
}

// IsHealth reports whether the result's problem is about health, not
// protection.
func (r Result) IsHealth() bool { return r.Impact == Health }

// skipped is a small helper for the common "cannot run" outcome.
func skipped(reason string) Outcome {
	return Outcome{Status: Skip, Detail: reason}
}
