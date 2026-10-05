package checks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	// OffRouter is set when a client run happened on another router's
	// network; travel-setup results were qualified by QualifyOffRouter.
	OffRouter bool `json:"off_router,omitempty"`
	// DurationMS is how long the whole run took, speed test included.
	DurationMS int64 `json:"duration_ms,omitempty"`
	// Uplink is the network the run went out on, when it could be read.
	Uplink *Uplink `json:"uplink,omitempty"`
	// UptimeS is how long the router had been up when the run started,
	// in seconds (router scope only). A drop between runs is a reboot.
	UptimeS int64          `json:"uptime_s,omitempty"`
	Results []Result       `json:"results"`
	Summary map[Status]int `json:"summary"`
}

// WriteJSON writes the report to path with mode 0600, creating the parent
// directory (0700) if needed. Results contain public IPs, so they are
// readable by the owner only. The write goes to a temp file first and is
// renamed into place, so a crash never leaves a half-written report.
func WriteJSON(path string, r Report) error {
	return WriteFileJSON(path, r)
}

// WriteFileJSON writes any value the way WriteJSON writes a report: 0600,
// indented, through a temp file and a rename.
func WriteFileJSON(path string, v any) error {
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
	if err := enc.Encode(v); err != nil {
		tmp.Close()
		return fmt.Errorf("encode %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("save %s: %w", filepath.Base(path), err)
	}
	return nil
}

// Uplink is the network a run went out on. Wi-Fi fields are empty on
// ethernet, and on macOS (the network name needs Location permission).
type Uplink struct {
	Kind      string `json:"kind,omitempty"` // "wifi" or "ethernet"
	Interface string `json:"interface"`
	Gateway   string `json:"gateway,omitempty"`
	SSID      string `json:"ssid,omitempty"`
	Band      string `json:"band,omitempty"` // "2.4 GHz", "5 GHz", "6 GHz"
	SignalDBm int    `json:"signal_dbm,omitempty"`
}

// Label is the short form for people: "Wi-Fi CoffeeShop, 5 GHz, -27 dBm",
// "ethernet eth0", or the interface name.
func (u Uplink) Label() string {
	switch {
	case u.Kind == "wifi" && u.SSID != "":
		s := "Wi-Fi " + strings.TrimSpace(u.SSID)
		if u.Band != "" {
			s += ", " + u.Band
		}
		if u.SignalDBm != 0 {
			s += fmt.Sprintf(", %d dBm", u.SignalDBm)
		}
		return s
	case u.Kind == "wifi":
		return "Wi-Fi " + u.Interface
	case u.Kind == "ethernet":
		return "ethernet " + u.Interface
	}
	return u.Interface
}

// orDash renders an empty value as "-".
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
