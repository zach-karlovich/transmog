package checks

import (
	"context"
	"fmt"
	"time"
)

// RunAll runs every check concurrently and returns results in the same order
// as the input, so output is stable between runs.
//
// Checks outside the current scope are skipped without running. All checks
// share the ctx deadline. A check that has not returned when ctx is done is
// reported as Warn "timed out" instead of blocking the run. Its goroutine is
// abandoned; it can still finish, but its late result lands in a buffered
// channel nobody reads, so it never races with the returned slice.
//
// onDone, if not nil, is called once per check as it finishes (including
// scope skips), always from the calling goroutine, so it needs no locking.
// It drives live progress output.
func RunAll(ctx context.Context, here Scope, list []Check, onDone func(Result)) []Result {
	type finished struct {
		index  int
		result Result
	}

	results := make([]Result, len(list))
	pending := make(map[int]bool)
	out := make(chan finished, len(list))
	start := time.Now()

	for i, c := range list {
		info := c.Info()
		results[i] = Result{ID: info.ID, Category: info.Category, Scope: info.Scope, Impact: info.Impact}

		if !info.Scope.Allows(here) {
			results[i].Status = Skip
			results[i].Detail = fmt.Sprintf(scopeSkipPrefix+"%s only; running as %s", info.Scope, here)
			if onDone != nil {
				onDone(results[i])
			}
			continue
		}

		pending[i] = true
		go func(i int, c Check, r Result) {
			began := time.Now()
			o := c.Run(ctx)
			r.Status, r.Value, r.Expected, r.Detail, r.Metrics = o.Status, o.Value, o.Expected, o.Detail, o.Metrics
			if o.Impact != "" {
				r.Impact = o.Impact
			}
			r.Fix = o.Fix
			r.DurationMS = time.Since(began).Milliseconds()
			out <- finished{i, r}
		}(i, c, results[i])
	}

	for len(pending) > 0 {
		select {
		case f := <-out:
			results[f.index] = f.result
			delete(pending, f.index)
			if onDone != nil {
				onDone(f.result)
			}
		case <-ctx.Done():
			for i := range pending {
				results[i].Status = Warn
				results[i].Detail = "timed out before the run deadline; result unknown"
				results[i].DurationMS = time.Since(start).Milliseconds()
			}
			return results
		}
	}
	return results
}

// Summary counts results by status.
func Summary(results []Result) map[Status]int {
	counts := map[Status]int{}
	for _, r := range results {
		counts[r.Status]++
	}
	return counts
}
