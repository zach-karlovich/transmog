package checks

import "strings"

// SectionTitles maps a check category to the heading it is grouped under.
// The terminal and the web page both use it, so they group the same way.
var SectionTitles = map[string]string{
	"connection":  "Connection",
	"network":     "This device",
	"tunnel":      "This device",
	"egress":      "Tunnel",
	"dns":         "DNS",
	"tailnet":     "Home & tailnet",
	"router":      "The router",
	"performance": "Performance",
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
