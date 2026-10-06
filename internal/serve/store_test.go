package serve

import (
	"context"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// inMemory counts the full reports a store holds.
func inMemory(s *Store) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, st := range s.runs {
		if st.report != nil {
			n++
		}
	}
	return n
}

// With --keep 0 (every run, the default off the router) memory holds the
// newest few full reports and every summary; older reports are read back
// from their files, on add and after a restart.
func TestStoreKeepAllHoldsFewReportsInMemory(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := range 6 {
		r := report(t0.Add(time.Duration(i)*time.Minute), checks.Pass, checks.Warn)
		ids = append(ids, RunID(r))
		if err := s.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	check := func(label string, s *Store) {
		t.Helper()
		if n := inMemory(s); n != 2 {
			t.Errorf("%s: %d full reports in memory, want 2", label, n)
		}
		if h := s.History(); len(h) != 6 || h[0].ID != ids[0] || h[5].ID != ids[5] || h[0].Checks["check-b"] != checks.Warn {
			t.Errorf("%s: history %+v", label, h)
		}
		for _, id := range ids {
			r, ok := s.Get(id)
			if !ok || RunID(r) != id || len(r.Results) != 2 {
				t.Errorf("%s: Get(%s): %v %+v", label, id, ok, r)
			}
		}
		if _, ok := s.Get("20260101T000000.000Z"); ok {
			t.Errorf("%s: an unknown run was found", label)
		}
		if latest, ok := s.Latest(); !ok || RunID(latest) != ids[5] {
			t.Errorf("%s: latest %v %v", label, RunID(latest), ok)
		}
		if h := s.RecentHistory(3); len(h) != 3 || h[0].ID != ids[3] || h[2].ID != ids[5] {
			t.Errorf("%s: recent history %+v", label, h)
		}
		if n := inMemory(s); n != 2 {
			t.Errorf("%s: Get kept reports in memory: %d", label, n)
		}
	}
	check("live", s)
	again, err := openStore(dir, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	check("reloaded", again)
}

// The page's boot data carries at most bootHistory summaries, the newest;
// /api/history still has them all.
func TestBootHistoryIsCapped(t *testing.T) {
	store, err := openStore(t.TempDir(), 0, 4)
	if err != nil {
		t.Fatal(err)
	}
	total := bootHistory + 5
	for i := range total {
		if err := store.Add(report(t0.Add(time.Duration(i)*time.Minute), checks.Pass)); err != nil {
			t.Fatal(err)
		}
	}
	g := newGatedRun()
	hub := NewHub()
	r := NewRunner(context.Background(), g.run, store, hub)
	h, err := NewHandler(testWeb, r, store, hub, Site{Version: "test", Scope: checks.ScopeClient, Interval: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	hist, _ := bootOf(t, srv)["history"].([]any)
	if len(hist) != bootHistory {
		t.Fatalf("boot history: %d summaries, want %d", len(hist), bootHistory)
	}
	newest := RunID(report(t0.Add(time.Duration(total-1) * time.Minute)))
	if last, _ := hist[len(hist)-1].(map[string]any); last["id"] != newest {
		t.Errorf("boot history ends at %v, want %s", last["id"], newest)
	}
	if n := len(store.History()); n != total {
		t.Errorf("full history: %d", n)
	}
}

// A run whose file could not be written is dropped once it leaves memory,
// so the history never lists a run that cannot be opened.
func TestUnwrittenRunLeavesWithItsReport(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	lost := report(t0, checks.Pass, checks.Pass)
	if err := s.Add(lost); err == nil {
		t.Skip("the directory is still writable (running as root?)")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(report(t0.Add(time.Minute), checks.Pass, checks.Pass)); err != nil {
		t.Fatal(err)
	}
	for _, sum := range s.History() {
		if sum.ID == RunID(lost) {
			t.Fatal("the unwritten run is still listed after leaving memory")
		}
	}
	if _, ok := s.Get(RunID(lost)); ok {
		t.Fatal("the unwritten run can still be fetched")
	}
}
