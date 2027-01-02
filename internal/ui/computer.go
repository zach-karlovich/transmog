package ui

// The result screen of a computer judged on its own. Its rules, each of
// which a test holds it to:
//
//   - the answer first: the headline, then a sentence, then the rows that
//     back it up, and what to do last, where the eye lands above the prompt;
//   - the words of the status page: a row is named as the page names it;
//   - one screen: a normal result fits 24 lines of 80 columns;
//   - a row that is not a pass says what was seen and what was expected;
//   - no meaning in color alone: every status has a mark, and the headline
//     is in words.

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// Layout of the computer screens: text starts at column 3 and never passes
// column 78, so it fits a terminal of 80 with room to spare.
const (
	computerWidth = 76 // text columns after the left pad
	rowPad        = "    "
	nameGap       = 4
	blockPad      = "    "
)

// IsTerminal reports whether f is a terminal a person is at.
func IsTerminal(f *os.File) bool { return isTerminal(f) }

// Mark is the mark and color of a status, for screens drawn elsewhere.
func Mark(t Term, s checks.Status) string {
	st := computerStyle(s)
	return painter(t.Color).paint(st.glyph, st.color, bold)
}

// computerStyle is statusStyles with a plain mark for a row that was not
// checked.
func computerStyle(s checks.Status) statusStyle {
	if s == checks.Skip {
		return statusStyle{"·", dim}
	}
	return statusStyles[s]
}

// ownWords are the rows whose value already says what was expected.
var ownWords = map[string]bool{
	checks.TunnelRouteID: true, "egress-ipv4": true, "egress-udp": true, "egress-ipv6": true, "dns-resolver": true,
}

// RenderComputer writes a computer-mode report.
func RenderComputer(w io.Writer, t Term, r checks.Report, opt Options) error {
	v := r.Verdict()
	if opt.Quiet {
		_, err := fmt.Fprintln(w, v.Title)
		return err
	}
	p := painter(t.Color)
	width := min(t.Width-len(leftPad), computerWidth)
	b := &strings.Builder{}
	para := func(text string, style ...string) {
		for _, line := range wrap(text, width) {
			fmt.Fprintf(b, "%s%s\n", leftPad, p.paint(line, style...))
		}
	}

	st := computerStyle(v.Status)
	b.WriteString("\n")
	para(st.glyph+" "+v.Title, st.color, bold)
	if v.Sentence != "" {
		b.WriteString("\n")
		para(v.Sentence)
	}

	nameWidth := 0
	for _, res := range r.Results {
		nameWidth = max(nameWidth, utf8.RuneCountInString(rowName(res.ID)))
	}
	valueCol := len(rowPad) + 1 + len(glyphGap) + nameWidth + nameGap
	valueWidth := max(len(leftPad)+width-valueCol, 20)
	indent := strings.Repeat(" ", valueCol)
	b.WriteString("\n")
	for _, res := range r.Results {
		rs := computerStyle(res.Status)
		name := fmt.Sprintf("%-*s", nameWidth+nameGap, rowName(res.ID))
		valueStyle := []string{}
		if res.Status == checks.Skip {
			name, valueStyle = p.paint(name, dim), []string{dim}
		}
		for i, line := range wrap(computerValue(res), valueWidth) {
			if i == 0 {
				fmt.Fprintf(b, "%s%s%s%s%s\n", rowPad, p.paint(rs.glyph, rs.color, bold), glyphGap, name, p.paint(line, valueStyle...))
				continue
			}
			fmt.Fprintf(b, "%s%s\n", indent, p.paint(line, valueStyle...))
		}
		for _, line := range computerDetail(res, opt) {
			for _, wrapped := range wrap(line, valueWidth) {
				fmt.Fprintf(b, "%s%s\n", indent, p.paint(wrapped, dim))
			}
		}
	}

	if v.NotChecked != "" {
		b.WriteString("\n")
		para(v.NotChecked)
	}
	if len(v.Todo) > 0 {
		fmt.Fprintf(b, "\n%s%s\n", leftPad, p.paint("What to do", bold))
		for _, item := range v.Todo {
			for _, line := range wrap(item, width-len(blockPad)+len(leftPad)) {
				fmt.Fprintf(b, "%s%s\n", blockPad, line)
			}
		}
	}
	if len(r.ConfigErrors) > 0 || len(r.ConfigNotes) > 0 {
		b.WriteString("\n")
		for _, e := range r.ConfigErrors {
			para("Settings problem, so the defaults were used: "+e, yellow)
		}
		for _, n := range r.ConfigNotes {
			para("Settings: "+n, yellow)
		}
	}

	b.WriteString("\n")
	foot := []string{"transmog " + r.Version, "this computer", checkCount(r), r.StartedAt.Local().Format("15:04")}
	if line := strings.Join(foot, partSep); utf8.RuneCountInString(line) <= width {
		fmt.Fprintf(b, "%s%s\n", leftPad, p.paint(line, dim))
	} else {
		para(line, dim)
	}
	if opt.Verbose {
		if opt.ModeWhy != "" {
			para("Judged as a computer of its own: "+opt.ModeWhy+".", dim)
		}
		if r.Computer != nil && r.ExpectedSource != "" {
			para("Tunnel: "+expectWords[r.Computer.Expect]+" ("+r.ExpectedSource+").", dim)
		}
	}
	if opt.SettingsNote != "" {
		para(opt.SettingsNote, dim)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// expectWords says what was expected of the tunnel, for -v.
var expectWords = map[string]string{
	checks.ExpectRequired: "must be up",
	checks.ExpectInUse:    "in use, so it is judged",
	checks.ExpectOff:      "off, though an exit address is approved",
	checks.ExpectNone:     "none expected",
	checks.ExpectUnknown:  "cannot tell",
}

// rowName is a check's name as the status page shows it.
func rowName(id string) string {
	if n, ok := checks.Names[id]; ok {
		return n
	}
	return id
}

// computerValue is what a row shows. The rows shared with the router keep
// their values in the report; here a few are put in a computer's words.
func computerValue(res checks.Result) string {
	switch {
	case res.Status == checks.Skip && res.Detail != "":
		return "not checked: " + res.Detail
	case res.Status == checks.Skip:
		return "not checked"
	case res.ID == "captive-portal" && res.Status == checks.Pass:
		return "none"
	case res.ID == "captive-portal" && res.Value == checks.PortalPending:
		return "a login page is in the way"
	case res.ID == "clock" && res.Value == "in sync":
		return "correct"
	case res.Value == "":
		return "no result"
	}
	return res.Value
}

// computerDetail is what goes under a row. Normally that is nothing: the
// value says it. A row shared with the router that is not a pass adds what
// a pass needs. With -v every row shows its internal name and all it knows.
func computerDetail(res checks.Result, opt Options) []string {
	problem := res.Status == checks.Warn || res.Status == checks.Fail
	if !opt.Verbose {
		if problem && !ownWords[res.ID] && res.Expected != "" {
			return []string{"expected: " + res.Expected}
		}
		return nil
	}
	lines := []string{"[" + res.ID + "]"}
	if res.Detail != "" && res.Status != checks.Skip {
		lines = append(lines, splitClauses(res.Detail)...)
	}
	if res.Expected != "" {
		lines = append(lines, "expected: "+res.Expected)
	}
	return lines
}

// checkCount is "7 checks in 4 s".
func checkCount(r checks.Report) string {
	n := len(r.Results)
	secs := (r.DurationMS + 500) / 1000
	took := fmt.Sprintf("%d s", secs)
	if secs < 1 {
		took = "under 1 s"
	}
	return fmt.Sprintf("%d check%s in %s", n, plural(n), took)
}
