package checks

import "strings"

// SectionTitles maps a check category to the heading it is grouped under.
// The terminal and the web page both use it, so they group the same way.
// Headings name what the checks are about, in plain words, with the same
// nouns the vitals and the posture line use ("Public IP", "Router
// security"): "network" and "tunnel" checks only run on a laptop and
// describe that laptop.
var SectionTitles = map[string]string{
	"connection":  "Internet connection",
	"network":     "This device",
	"tunnel":      "This device",
	"egress":      "Public IP and leaks",
	"dns":         "DNS",
	"tailnet":     "Home over Tailscale",
	"router":      "Router security",
	"performance": "Speed",
}

// SectionTitle returns the heading for a category.
func SectionTitle(category string) string {
	if t, ok := SectionTitles[category]; ok {
		return t
	}
	return "Other"
}

// OutOfScope reports whether a result is a skip because the check only
// applies elsewhere (client or router). Those are hidden from summaries:
// they say nothing about this run.
func (r Result) OutOfScope() bool {
	return r.Status == Skip && strings.HasPrefix(r.Detail, scopeSkipPrefix)
}

// scopeSkipPrefix starts the detail the runner writes for scope skips.
const scopeSkipPrefix = "valid on "
