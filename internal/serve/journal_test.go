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
	long := strings.Repeat("x", 200)
	for i := 0; i < 1000; i++ {
		j.Add("tunnel", long)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > journalMaxBytes+journalKeep*300 {
		t.Fatalf("journal grew to %d bytes", fi.Size())
	}
	if n := len(OpenJournal(path, nil).Recent(10000)); n > journalKeep {
		t.Fatalf("kept %d entries", n)
	}
}

func TestJournalMemoryOnly(t *testing.T) {
	j := OpenJournal("", nil)
	j.Add("service", "started")
	if len(j.Recent(5)) != 1 {
		t.Fatal("memory-only journal should keep entries")
	}
}
