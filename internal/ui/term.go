// Package ui renders reports for humans: grouped, colored, wrapped to the
// terminal width, with a live status line while checks run. Everything
// degrades to plain text when output is not a terminal (pipes, files, CI) or
// when NO_COLOR is set.
package ui

import (
	"io"
	"os"
	"strconv"
)

// Term describes where output is going.
type Term struct {
	Width       int  // columns to wrap to
	Color       bool // emit ANSI colors
	Interactive bool // a live status line may be drawn
}

// Width limits. Very wide terminals read better with a capped line length.
const (
	defaultWidth = 100
	minWidth     = 50
	maxWidth     = 140
)

// Detect inspects w (normally os.Stdout) and the environment. Anything that
// is not a terminal file (a buffer, a pipe, a log file) gets plain text.
func Detect(w io.Writer) Term {
	f, isFile := w.(*os.File)
	interactive := isFile && isTerminal(f)

	width := defaultWidth
	if cols, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && cols > 0 {
		width = cols
	}
	if interactive {
		if cols, ok := terminalWidth(f); ok {
			width = cols
		}
	}
	width = min(max(width, minWidth), maxWidth)

	// https://no-color.org: any non-empty NO_COLOR disables color.
	color := interactive && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	return Term{Width: width, Color: color, Interactive: interactive}
}

// isTerminal reports whether f is a character device (a terminal), using only
// the standard library.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
