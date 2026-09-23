package ui

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// Options control how much is shown.
type Options struct {
	// Verbose shows every detail line for every check. By default passing
	// checks show only their first detail line; warnings and failures always
	// show everything.
	Verbose bool
}

// Layout: two spaces, a status glyph, two spaces, then the check ID padded
// to the longest ID, two spaces, then the value. Detail lines are indented
// to the value column.
const (
	leftPad  = "  "
	glyphGap = "  "
	idGap    = "  "
)

// Render writes the report. Output never exceeds t.Width columns.
func Render(w io.Writer, t Term, r checks.Report, opt Options) error {
	p := painter(t.Color)
	b := &strings.Builder{}

	idWidth := 0
	for _, res := range r.Results {
		idWidth = max(idWidth, len(res.ID))
	}
	valueCol := len(leftPad) + 1 + len(glyphGap) + idWidth + len(idGap)
	textWidth := max(t.Width-valueCol, 20)
	indent := strings.Repeat(" ", valueCol)

	writeHeader(b, p, r, t.Width)

	section := ""
	for _, res := range r.Results {
		if title := sectionTitle[res.Category]; title != section {
			section = title
			fmt.Fprintf(b, "\n%s%s\n", leftPad, p.paint(strings.ToUpper(section), bold, dim))
		}

		st := statusStyles[res.Status]
		id := fmt.Sprintf("%-*s", idWidth, res.ID)
		value := truncate(orDash(res.Value), textWidth)
		if res.Status == checks.Skip {
			id, value = p.paint(id, dim), p.paint("skipped", dim)
		} else {
			id, value = p.paint(id, bold), p.paint(value, cyan)
		}
		fmt.Fprintf(b, "%s%s%s%s%s%s\n", leftPad, p.paint(st.glyph, st.color, bold), glyphGap, id, idGap, value)

		for _, line := range detailLines(res, opt) {
			for _, wrapped := range wrap(line, textWidth) {
				fmt.Fprintf(b, "%s%s\n", indent, p.paint(wrapped, dim))
			}
		}
	}

	writeFooter(b, p, r, t.Width)
	_, err := io.WriteString(w, b.String())
	return err
}

func writeHeader(b *strings.Builder, p painter, r checks.Report, width int) {
	expect := r.ExpectedEgress
	if r.ExpectedSource != "" && r.ExpectedSource != "unset" {
		expect += " (" + r.ExpectedSource + ")"
	}
	writeParts(b, p, width, []part{
		{"transmog " + r.Version, []string{bold}},
		{string(r.Scope), nil},
		{"expect " + expect, nil},
		{r.StartedAt.Local().Format("2006-01-02 15:04"), nil},
	})
}

func writeFooter(b *strings.Builder, p painter, r checks.Report, width int) {
	s := r.Summary
	b.WriteString("\n")
	writeParts(b, p, width, []part{
		{fmt.Sprintf("%d passed", s[checks.Pass]), []string{green}},
		{fmt.Sprintf("%d warning%s", s[checks.Warn], plural(s[checks.Warn])), []string{yellow}},
		{fmt.Sprintf("%d failed", s[checks.Fail]), []string{red}},
		{fmt.Sprintf("%d skipped", s[checks.Skip]), []string{dim}},
	})

	var failed, warned []string
	for _, res := range r.Results {
		switch res.Status {
		case checks.Fail:
			failed = append(failed, res.ID)
		case checks.Warn:
			warned = append(warned, res.ID)
		}
	}
	verdict, style := "✓ All checks passed", green
	switch {
	case len(failed) > 0:
		verdict, style = "✗ Not fully protected: "+strings.Join(failed, ", "), red
	case len(warned) > 0:
		verdict, style = "! Passed with warnings: "+strings.Join(warned, ", "), yellow
	}
	for _, line := range wrap(verdict, width-len(leftPad)) {
		fmt.Fprintf(b, "%s%s\n", leftPad, p.paint(line, style, bold))
	}
}

// part is one styled piece of a header or footer line.
type part struct {
	text  string
	style []string
}

// partSep separates parts on a line.
const partSep = "  ·  "

// writeParts lays parts out left to right, starting a new line whenever the
// next part would pass width. Width is measured on the plain text, so ANSI
// codes never count toward it.
func writeParts(b *strings.Builder, p painter, width int, parts []part) {
	lineLen := 0
	b.WriteString(leftPad)
	for i, pt := range parts {
		n := utf8.RuneCountInString(pt.text)
		if i > 0 {
			if len(leftPad)+lineLen+len(partSep)+n > width {
				b.WriteString("\n" + leftPad)
				lineLen = 0
			} else {
				b.WriteString(p.paint(partSep, dim))
				lineLen += len(partSep)
			}
		}
		b.WriteString(p.paint(pt.text, pt.style...))
		lineLen += n
	}
	b.WriteString("\n")
}

// detailLines splits a check's detail into readable lines. Details are
// written as "; "-separated clauses; each becomes its own line. Problems
// also show what a pass requires.
func detailLines(res checks.Result, opt Options) []string {
	if res.Detail == "" {
		return nil
	}
	lines := splitClauses(res.Detail)
	showAll := opt.Verbose || res.Status == checks.Warn || res.Status == checks.Fail
	if !showAll {
		return lines[:1]
	}
	if (res.Status == checks.Warn || res.Status == checks.Fail) && res.Expected != "" {
		lines = append(lines, "expected: "+res.Expected)
	}
	return lines
}

// splitClauses splits on "; " but never inside parentheses, so an aside
// like "(internet: en0; NAS: en0)" stays in one piece.
func splitClauses(s string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth = max(depth-1, 0)
		case ';':
			if depth == 0 && i+1 < len(s) && s[i+1] == ' ' {
				out = append(out, s[start:i])
				start = i + 2
				i++
			}
		}
	}
	return append(out, s[start:])
}

// wrap breaks s into lines of at most width runes, at spaces where possible.
func wrap(s string, width int) []string {
	var lines []string
	var line strings.Builder
	lineLen := 0
	for _, word := range strings.Fields(s) {
		wl := utf8.RuneCountInString(word)
		for wl > width { // a single word longer than the line: hard split
			if lineLen > 0 {
				lines = append(lines, line.String())
				line.Reset()
				lineLen = 0
			}
			head, tail := splitRunes(word, width)
			lines = append(lines, head)
			word, wl = tail, utf8.RuneCountInString(tail)
		}
		switch {
		case lineLen == 0:
			line.WriteString(word)
			lineLen = wl
		case lineLen+1+wl <= width:
			line.WriteString(" " + word)
			lineLen += 1 + wl
		default:
			lines = append(lines, line.String())
			line.Reset()
			line.WriteString(word)
			lineLen = wl
		}
	}
	if lineLen > 0 {
		lines = append(lines, line.String())
	}
	return lines
}

// truncate shortens s to width runes, ending with an ellipsis if cut.
func truncate(s string, width int) string {
	if utf8.RuneCountInString(s) <= width {
		return s
	}
	head, _ := splitRunes(s, width-1)
	return head + "…"
}

func splitRunes(s string, n int) (string, string) {
	r := []rune(s)
	return string(r[:n]), string(r[n:])
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
