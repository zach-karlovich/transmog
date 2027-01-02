package ui

import (
	"io"

	"github.com/zach-karlovich/transmog/internal/checks"
)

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

// Style marks up the words around a report: a question, a help page, the
// settings. It adds weight and color when the terminal takes them and
// nothing otherwise, so no word, mark or space depends on it: a screen
// reads the same in a pipe, in a log and with NO_COLOR set.
type Style struct{ p painter }

// StyleFor is the style for what is written to w.
func StyleFor(w io.Writer) Style { return StyleOf(Detect(w)) }

// StyleOf is the style for a terminal.
func StyleOf(t Term) Style { return Style{painter(t.Color)} }

// Title is a heading, or a question.
func (s Style) Title(text string) string { return s.p.paint(text, bold) }

// Key is something to type: a letter to answer with, a command, an option.
func (s Style) Key(text string) string { return s.p.paint(text, cyan) }

// Value is the one thing on the screen to look at, such as an address.
func (s Style) Value(text string) string { return s.p.paint(text, bold) }

// Faint is what can be skipped on a first read.
func (s Style) Faint(text string) string { return s.p.paint(text, dim) }

// Good marks something that went well.
func (s Style) Good(text string) string { return s.p.paint(text, green, bold) }
