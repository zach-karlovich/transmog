package serve

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJournalPersistsAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.log")
	j := OpenJournal(path, nil)
	clock := time.Date(2026, 9, 24, 9, 0, 0, 0, time.UTC)
	j.now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	j.Add("tunnel", "tunnel down: tailscale Starting")
	j.Add("tunnel", "tunnel up")

	again := OpenJournal(path, nil)
	got := again.Recent(10)
	if len(got) != 2 || got[0].Text != "tunnel down: tailscale Starting" || got[1].Kind != "tunnel" {
		t.Fatalf("got %+v", got)
	}
	if r := again.Recent(1); len(r) != 1 || r[0].Text != "tunnel up" {
		t.Fatalf("recent: %+v", r)
	}
}

func TestJournalStaysSmall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.log")
	j := OpenJournal(path, nil)
	// Long entries: 200 of these are well past the old 32 KB cap, which
	// made every further addition rewrite the whole file.
	long := strings.Repeat("x", 300)
	for i := 0; i < 1000; i++ {
		j.Add("tunnel", long)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A rewrite at additions 401, 602 and 803 leaves 200 lines each time;
	// the 197 after the last one are appended. One rewrite per 201
	// additions, whatever the entries weigh.
	if n := strings.Count(string(b), "\n"); n != 397 {
		t.Fatalf("the file has %d lines, want 397", n)
	}
	again := OpenJournal(path, nil)
	if n := len(again.Recent(10000)); n != journalKeep {
		t.Fatalf("kept %d entries", n)
	}
	// A reopened journal counts the lines already in the file.
	for i := 0; i < 4; i++ {
		again.Add("tunnel", long)
	}
	if b, _ = os.ReadFile(path); strings.Count(string(b), "\n") != journalKeep {
		t.Fatalf("after reopening, the rewrite at 400 lines left %d", strings.Count(string(b), "\n"))
	}
}

func TestJournalMemoryOnly(t *testing.T) {
	j := OpenJournal("", nil)
	j.Add("service", "started")
	if len(j.Recent(5)) != 1 {
		t.Fatal("memory-only journal should keep entries")
	}
}
