package checks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Report is one complete run, as written to JSON.
type Report struct {
	Tool           string    `json:"tool"`
	Version        string    `json:"version"`
	StartedAt      time.Time `json:"started_at"`
	Scope          Scope     `json:"scope"`
	ExpectedEgress string    `json:"expected_egress"`
	ExpectedSource string    `json:"expected_source"`
	// OffBeryl is set when a client run happened on another router's
	// network; travel-setup results were qualified by QualifyOffBeryl.
	OffBeryl bool           `json:"off_beryl,omitempty"`
	Results  []Result       `json:"results"`
	Summary  map[Status]int `json:"summary"`
}

// WriteJSON writes the report to path with mode 0600, creating the parent
// directory (0700) if needed. Results contain public IPs, so they are
// readable by the owner only. The write goes to a temp file first and is
// renamed into place, so a crash never leaves a half-written report.
func WriteJSON(path string, r Report) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".transmog-*.json") // CreateTemp uses mode 0600
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename

	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		tmp.Close()
		return fmt.Errorf("encode report: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("save report: %w", err)
	}
	return nil
}

// orDash renders an empty value as "-".
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
