package checks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Report is one complete run, as written to JSON.
type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	Scope     Scope     `json:"scope"`
	// ExpectedEgress is the profile this run judged by, already resolved:
	// home, direct, none, or unset when it could not be decided.
	// ExpectedSource says where it came from ("config", "flag", "auto: no
	// tunnel found", "router: exit node 100.64.0.20, switch on").
	ExpectedEgress string `json:"expected_egress"`
	ExpectedSource string `json:"expected_source"`
	// Tunnel is "other" when the router sends LAN traffic into a VPN
	// transmog does not check, and TunnelInterface is its interface
	// ("wgclient1"). Empty for Tailscale's tunnel or none.
	Tunnel          string `json:"tunnel,omitempty"`
	TunnelInterface string `json:"tunnel_interface,omitempty"`
	// OffRouter is set when a client run happened on another router's
	// network; travel-setup results were qualified by QualifyOffRouter.
	// Reports written before 2026-10 call it off_beryl; both are read.
	OffRouter bool `json:"off_router,omitempty"`
	// ConfigErrors lists the problems of a config that did not load: the
	// run used the defaults instead, and the page links to Settings.
	ConfigErrors []string `json:"config_errors,omitempty"`
	// ConfigNotes are settings that loaded but cannot do what they look
	// like they do (config.Config.Notes), such as an example home_ip.
	ConfigNotes []string `json:"config_notes,omitempty"`
	// DurationMS is how long the whole run took, speed test included.
	DurationMS int64 `json:"duration_ms,omitempty"`
	// Uplink is the network the run went out on, when it could be read.
	Uplink *Uplink `json:"uplink,omitempty"`
	// UptimeS is how long the router had been up when the run started,
	// in seconds (router scope only). A drop between runs is a reboot.
	UptimeS int64          `json:"uptime_s,omitempty"`
	Results []Result       `json:"results"`
	Summary map[Status]int `json:"summary"`
	// Fixes are settings the run found out of date that belong to no one
	// check (the router's exit node setting, read before the checks ran).
	Fixes []Fix `json:"fixes,omitempty"`
	// Computer is this computer's own route and what is expected of it.
	// Set only in computer mode.
	Computer *Computer `json:"computer,omitempty"`
	// KillSwitch is what a tunnel drop does to the LAN, as fail-closed read
	// it from the routing rules: "on" (held) or "off" (it leaks), or the
	// setting labeled as one, "on (setting)" or "off (setting)", when
	// fail-closed could not tell. Router scope under the home profile
	// only; the page shows it as a vital. Runs before 2026-10 stored the
	// setting as "on" or "off" in every mode.
	KillSwitch string `json:"kill_switch,omitempty"`
}

// ReportSchema is the "schema" number in a report's JSON. It goes up when a
// field is removed, renamed or changes meaning, so a script can tell that
// what it reads is what it was written for. A new field does not change it.
const ReportSchema = 1

// MarshalJSON adds the schema number, the verdict and the posture. The last
// two are computed from the results as they are now (masked, if they were),
// so every reader of the JSON gets the same headline, old stored runs
// included.
func (r Report) MarshalJSON() ([]byte, error) {
	type plain Report // without methods: no recursion
	return json.Marshal(struct {
		Schema int `json:"schema"`
		plain
		Verdict Verdict `json:"verdict"`
		Posture Posture `json:"posture"`
	}{ReportSchema, plain(r), r.Verdict(), r.Posture()})
}

// UnmarshalJSON reads reports old and new: off_beryl and the on-beryl check
// are the names before the router rename. schema, verdict and posture are
// not read back; the last two are computed again when needed.
func (r *Report) UnmarshalJSON(b []byte) error {
	type plain Report
	var aux struct {
		plain
		OffBeryl bool `json:"off_beryl"`
	}
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&aux); err != nil {
		return err
	}
	*r = Report(aux.plain)
	r.OffRouter = r.OffRouter || aux.OffBeryl
	for i := range r.Results {
		if r.Results[i].ID == "on-beryl" {
			r.Results[i].ID = "on-router"
		}
	}
	return nil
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
