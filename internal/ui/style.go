package ui

import "github.com/zach-karlovich/transmog/internal/checks"

// ANSI SGR codes. Kept to the basic 16 colors so any terminal theme works.
const (
	reset  = "\x1b[0m"
	bold   = "\x1b[1m"
	dim    = "\x1b[2m"
	red    = "\x1b[31m"
	green  = "\x1b[32m"
	yellow = "\x1b[33m"
	cyan   = "\x1b[36m"
)

// painter applies styles only when color is enabled.
type painter bool

func (p painter) paint(s string, codes ...string) string {
	if !p || s == "" {
		return s
	}
	out := ""
	for _, c := range codes {
		out += c
	}
	return out + s + reset
}

// statusStyle is the glyph and color for each status.
type statusStyle struct {
	glyph, color string
}

var statusStyles = map[checks.Status]statusStyle{
	checks.Pass: {"✓", green},
	checks.Warn: {"!", yellow},
	checks.Fail: {"✗", red},
	checks.Skip: {"–", dim},
}

// sectionTitle maps a check category to the heading it is grouped under.
var sectionTitle = map[string]string{
	"network":     "This device",
	"tunnel":      "This device",
	"egress":      "Egress",
	"dns":         "DNS",
	"tailnet":     "Home & tailnet",
	"performance": "Performance",
}
