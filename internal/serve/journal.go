package serve

// The journal records changes, not measurements: the tunnel going down or
// coming back, the uplink changing, the exit node switched, the verdict
// changing. Run history lives in RAM; the journal is a small file on flash
// (on the router), so an outage still leaves evidence after a reboot.
// Entries are rare (transitions only), and the file is capped.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one journal line.
type Entry struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"` // "service", "tunnel", "uplink", "switch", "verdict"
	Text string    `json:"text"`
}

// journalKeep is how many entries are kept. The file is rewritten with
// them once it holds twice as many lines, so however long the entries are
// it is one rewrite per journalKeep additions, and an append otherwise.
const journalKeep = 200

// Journal appends entries to a file (JSON lines) and keeps them in memory.
// With an empty path it is memory-only.
type Journal struct {
	mu      sync.Mutex
	path    string
	entries []Entry
	lines   int // lines in the file since it was last rewritten
	hub     *Hub
	now     func() time.Time
}

// OpenJournal loads existing entries from path, if any.
func OpenJournal(path string, hub *Hub) *Journal {
	j := &Journal{path: path, hub: hub, now: time.Now}
	if path == "" {
		return j
	}
	if data, err := os.ReadFile(path); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			j.lines++
			var e Entry
			if json.Unmarshal(sc.Bytes(), &e) == nil && !e.At.IsZero() {
				j.entries = append(j.entries, e)
			}
		}
	}
	if len(j.entries) > journalKeep {
		j.entries = j.entries[len(j.entries)-journalKeep:]
	}
	return j
}

// Add records one change. Write errors are ignored: the journal is evidence,
// never a reason to stop checking.
func (j *Journal) Add(kind, text string) {
	e := Entry{At: j.now().UTC().Truncate(time.Second), Kind: kind, Text: text}
	j.mu.Lock()
	j.entries = append(j.entries, e)
	if len(j.entries) > journalKeep {
		j.entries = j.entries[len(j.entries)-journalKeep:]
	}
	j.persist(e)
	j.mu.Unlock()
	if j.hub != nil {
		j.hub.Publish("journal", e)
	}
}

// Recent returns up to n entries, newest last.
func (j *Journal) Recent(n int) []Entry {
	j.mu.Lock()
	defer j.mu.Unlock()
	if n > len(j.entries) {
		n = len(j.entries)
	}
	return append([]Entry(nil), j.entries[len(j.entries)-n:]...)
}

// persist appends e, or rewrites the kept entries (e among them) once the
// file holds twice journalKeep lines. Called with j.mu held.
func (j *Journal) persist(e Entry) {
	if j.path == "" {
		return
	}
	if j.lines >= 2*journalKeep {
		var b bytes.Buffer
		for _, x := range j.entries {
			line, _ := json.Marshal(x)
			b.Write(append(line, '\n'))
		}
		tmp := filepath.Join(filepath.Dir(j.path), ".journal.tmp")
		if os.WriteFile(tmp, b.Bytes(), 0o600) == nil && os.Rename(tmp, j.path) == nil {
			j.lines = len(j.entries)
		}
		return
	}
	j.lines++
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	line, _ := json.Marshal(e)
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
}
