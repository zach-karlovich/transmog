package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeCheck returns a fixed outcome after an optional delay.
type fakeCheck struct {
	id    string
	scope Scope
	delay time.Duration
	out   Outcome
	ran   *bool
}

func (f fakeCheck) Info() Info { return Info{ID: f.id, Category: "test", Scope: f.scope} }

func (f fakeCheck) Run(ctx context.Context) Outcome {
	if f.ran != nil {
		*f.ran = true
	}
	select {
	case <-time.After(f.delay):
		return f.out
	case <-ctx.Done():
		time.Sleep(50 * time.Millisecond) // a badly behaved check that ignores cancellation for a while
		return f.out
	}
}

func TestRunAllKeepsOrderAndRunsConcurrently(t *testing.T) {
	list := []Check{
		fakeCheck{id: "slow", scope: ScopeBoth, delay: 100 * time.Millisecond, out: Outcome{Status: Pass}},
		fakeCheck{id: "fast", scope: ScopeBoth, out: Outcome{Status: Fail, Value: "v", Detail: "d"}},
		fakeCheck{id: "medium", scope: ScopeBoth, delay: 50 * time.Millisecond, out: Outcome{Status: Warn}},
	}
	start := time.Now()
	res := RunAll(context.Background(), ScopeClient, list, nil)
	if took := time.Since(start); took > 180*time.Millisecond {
		t.Errorf("checks should run concurrently, took %v", took)
	}
	for i, want := range []string{"slow", "fast", "medium"} {
		if res[i].ID != want {
			t.Fatalf("result %d is %s, want %s", i, res[i].ID, want)
		}
	}
	if res[1].Status != Fail || res[1].Value != "v" || res[1].Detail != "d" || res[1].Category != "test" {
		t.Fatalf("fields not copied: %+v", res[1])
	}
}

func TestRunAllSkipsOutOfScopeWithoutRunning(t *testing.T) {
	ran := false
	list := []Check{fakeCheck{id: "router-only", scope: ScopeRouter, out: Outcome{Status: Pass}, ran: &ran}}
	res := RunAll(context.Background(), ScopeClient, list, nil)
	if res[0].Status != Skip || !strings.Contains(res[0].Detail, "router only") {
		t.Fatalf("got %+v", res[0])
	}
	if ran {
		t.Fatal("out-of-scope check must not run")
	}
}

// A check still running at the deadline is reported as a warn, never a
// pass, and never blocks the run.
func TestRunAllDeadline(t *testing.T) {
	list := []Check{
		fakeCheck{id: "hung", scope: ScopeBoth, delay: time.Hour, out: Outcome{Status: Pass}},
		fakeCheck{id: "quick", scope: ScopeBoth, out: Outcome{Status: Pass}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := RunAll(ctx, ScopeClient, list, nil)
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("RunAll must return promptly at the deadline")
	}
	if res[0].Status != Warn || !strings.Contains(res[0].Detail, "timed out") {
		t.Fatalf("hung check: %+v", res[0])
	}
	if res[1].Status != Pass {
		t.Fatalf("quick check: %+v", res[1])
	}
	time.Sleep(100 * time.Millisecond) // let the hung goroutine finish; -race checks it does not touch res
}

func TestWorstAndScope(t *testing.T) {
	if Worst() != Skip || Worst(Pass, Skip) != Pass || Worst(Pass, Warn) != Warn || Worst(Warn, Fail, Pass) != Fail {
		t.Fatal("Worst ordering wrong")
	}
	if !ScopeBoth.Allows(ScopeRouter) || !ScopeClient.Allows(ScopeClient) || ScopeClient.Allows(ScopeRouter) {
		t.Fatal("Scope.Allows wrong")
	}
}

func sampleReport() Report {
	return Report{
		Tool: "transmog", Version: "test", StartedAt: time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC),
		Scope: ScopeClient, ExpectedEgress: "home", ExpectedSource: "flag",
		Results: []Result{{ID: "egress-ipv4", Category: "egress", Scope: ScopeBoth, Status: Pass,
			Value: "203.0.113.7", Expected: "home 203.0.113.7", Detail: "ok", DurationMS: 12}},
		Summary: map[Status]int{Pass: 1},
	}
}

func TestWriteJSONPermissionsAndSchema(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "run.json")
	// A pre-existing world-readable file must be replaced, not reused.
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.WriteFile(path, []byte("old"), 0o644)

	if err := WriteJSON(path, sampleReport()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("report mode %v, want 0600", perm)
	}

	raw, _ := os.ReadFile(path)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	result := doc["results"].([]any)[0].(map[string]any)
	for _, key := range []string{"id", "category", "scope", "status", "value", "expected", "detail", "duration_ms"} {
		if _, ok := result[key]; !ok {
			t.Errorf("result is missing %q (CLAUDE.md contract)", key)
		}
	}
	for _, geo := range []string{"latitude", "longitude", "city", "country"} {
		if bytes.Contains(raw, []byte(geo)) {
			t.Errorf("report must not contain geo field %q", geo)
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}
