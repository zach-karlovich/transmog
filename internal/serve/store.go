// Package serve is transmog's agent mode: it runs the checks on a schedule
// and on demand, keeps recent reports, and serves them to a small web page
// with live progress over server-sent events.
package serve

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// RunID names a report. Millisecond precision keeps IDs unique even when
// runs are started back to back.
func RunID(r checks.Report) string {
	return r.StartedAt.UTC().Format("20060102T150405.000Z")
}

// Summary is the compact form of a report used for history: enough to draw
// one tick per check per run without shipping every detail line.
type Summary struct {
	ID             string                   `json:"id"`
	StartedAt      time.Time                `json:"started_at"`
	Verdict        checks.Verdict           `json:"verdict"`
	OffRouter      bool                     `json:"off_router,omitempty"`
	ExpectedEgress string                   `json:"expected_egress"`
	Checks         map[string]checks.Status `json:"checks"`
	Speed          map[string]float64       `json:"speed,omitempty"`
}

// Summarize builds the history entry for a report.
func Summarize(r checks.Report) Summary {
	s := Summary{
		ID: RunID(r), StartedAt: r.StartedAt, Verdict: r.Verdict(), OffRouter: r.OffRouter,
		ExpectedEgress: r.ExpectedEgress, Checks: make(map[string]checks.Status, len(r.Results)),
	}
	for _, res := range r.Results {
		s.Checks[res.ID] = res.Status
		if res.ID == "speed" && len(res.Metrics) > 0 {
			s.Speed = res.Metrics
		}
	}
	return s
}

// SpeedPoint is one speed test, kept apart from run history so tests
// outlive run pruning: a test every few days would otherwise never show a
// trend. Uplink says which network it measured; ExpectedEgress whether the
// traffic went through home or out directly (different paths).
type SpeedPoint struct {
	ID             string             `json:"id"`
	StartedAt      time.Time          `json:"started_at"`
	Status         checks.Status      `json:"status"`
	Grade          string             `json:"grade"`
	ExpectedEgress string             `json:"expected_egress"`
	Uplink         *checks.Uplink     `json:"uplink,omitempty"`
	Metrics        map[string]float64 `json:"metrics"`
}

// speedPointOf returns the report's speed test, if it ran and measured.
func speedPointOf(r checks.Report) (SpeedPoint, bool) {
	for _, res := range r.Results {
		if res.ID == "speed" && len(res.Metrics) > 0 {
			return SpeedPoint{
				ID: RunID(r), StartedAt: r.StartedAt, Status: res.Status, Grade: res.Detail,
				ExpectedEgress: r.ExpectedEgress, Uplink: r.Uplink, Metrics: res.Metrics,
			}, true
		}
	}
	return SpeedPoint{}, false
}

// speedKeep is how many speed tests are kept, and speedFile where.
const (
	speedKeep = 48
	speedFile = "speed.json"
)

type stored struct {
	report checks.Report
	path   string
}

// Store keeps the last keep reports in memory and as JSON files in dir. On
// the router dir is under /tmp, so history survives a service restart but
// not a reboot, and never wears the flash. keep 0 keeps every run: on a
// laptop, runs/ is the user's own record and nothing in it is deleted.
type Store struct {
	dir  string
	keep int

	mu    sync.RWMutex
	runs  []stored     // oldest first
	speed []SpeedPoint // oldest first, at most speedKeep
}

// OpenStore loads existing reports from dir (including ones written by
// `transmog run`), keeps the newest keep, and deletes the rest; with keep
// 0 it deletes nothing.
func OpenStore(dir string, keep int) (*Store, error) {
	if keep < 0 {
		return nil, fmt.Errorf("keep must be 0 (keep every run) or more, got %d", keep)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	s := &Store{dir: dir, keep: keep}
	paths, err := filepath.Glob(filepath.Join(dir, "run-*.json"))
	if err != nil {
		return nil, err
	}
	for _, p := range paths {
		r, err := readReport(p)
		if err != nil {
			continue // a foreign or damaged file is not ours to judge; leave it
		}
		s.runs = append(s.runs, stored{report: r, path: p})
	}
	sort.SliceStable(s.runs, func(i, j int) bool {
		return s.runs[i].report.StartedAt.Before(s.runs[j].report.StartedAt)
	})
	s.loadSpeed()
	s.prune()
	return s, nil
}

// loadSpeed reads speed.json and adds tests from kept runs it lacks (runs
// written before the file existed, or by `transmog run --speed`).
func (s *Store) loadSpeed() {
	if b, err := os.ReadFile(filepath.Join(s.dir, speedFile)); err == nil {
		_ = json.Unmarshal(b, &s.speed) // damaged: start over from the runs
	}
	have := map[string]bool{}
	for _, p := range s.speed {
		have[p.ID] = true
	}
	for _, st := range s.runs {
		if p, ok := speedPointOf(st.report); ok && !have[p.ID] {
			s.speed = append(s.speed, p)
		}
	}
	sort.SliceStable(s.speed, func(i, j int) bool { return s.speed[i].StartedAt.Before(s.speed[j].StartedAt) })
	if len(s.speed) > speedKeep {
		s.speed = s.speed[len(s.speed)-speedKeep:]
	}
}

func readReport(path string) (checks.Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return checks.Report{}, err
	}
	var r checks.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return checks.Report{}, err
	}
	if r.Tool != "transmog" || r.StartedAt.IsZero() {
		return checks.Report{}, fmt.Errorf("%s: not a transmog report", path)
	}
	return r, nil
}

// Add stores a report. It is kept in memory even if writing the file fails,
// so the page stays current; the error is returned for logging.
func (s *Store) Add(r checks.Report) error {
	path := filepath.Join(s.dir, "run-"+RunID(r)+".json")
	err := checks.WriteJSON(path, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		path = ""
	}
	s.runs = append(s.runs, stored{report: r, path: path})
	s.prune()
	if p, ok := speedPointOf(r); ok {
		s.speed = append(s.speed, p)
		if len(s.speed) > speedKeep {
			s.speed = append([]SpeedPoint(nil), s.speed[len(s.speed)-speedKeep:]...)
		}
		if werr := checks.WriteFileJSON(filepath.Join(s.dir, speedFile), s.speed); err == nil {
			err = werr
		}
	}
	return err
}

// SpeedHistory returns the kept speed tests, oldest first.
func (s *Store) SpeedHistory() []SpeedPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]SpeedPoint(nil), s.speed...)
}

// prune drops the oldest reports beyond keep; keep 0 never prunes. Callers
// hold mu (or own s).
func (s *Store) prune() {
	for s.keep > 0 && len(s.runs) > s.keep {
		if p := s.runs[0].path; p != "" && strings.HasPrefix(filepath.Base(p), "run-") {
			_ = os.Remove(p)
		}
		s.runs[0] = stored{}
		s.runs = s.runs[1:]
	}
}

// Latest returns the newest report.
func (s *Store) Latest() (checks.Report, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.runs) == 0 {
		return checks.Report{}, false
	}
	return s.runs[len(s.runs)-1].report, true
}

// Get returns the report with the given ID.
func (s *Store) Get(id string) (checks.Report, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, st := range s.runs {
		if RunID(st.report) == id {
			return st.report, true
		}
	}
	return checks.Report{}, false
}

// History returns every kept run, oldest first, in summary form.
func (s *Store) History() []Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Summary, len(s.runs))
	for i, st := range s.runs {
		out[i] = Summarize(st.report)
	}
	return out
}
