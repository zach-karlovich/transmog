package ui

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// Spinner draws a single live status line ("⠋ running checks · 7/11 done")
// so long operations never look hung. It draws nothing when the terminal is
// not interactive, so pipes and logs stay clean.
type Spinner struct {
	w       io.Writer
	enabled bool
	width   int
	color   painter

	mu      sync.Mutex
	message string
	stop    chan struct{}
	done    chan struct{}
}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// spinnerTick is the redraw interval.
const spinnerTick = 100 * time.Millisecond

// clearLine returns the cursor to column 0 and erases the line.
const clearLine = "\r\x1b[2K"

// NewSpinner returns a spinner writing to w (normally stderr).
func NewSpinner(w io.Writer, t Term) *Spinner {
	return &Spinner{w: w, enabled: t.Interactive, width: t.Width, color: painter(t.Color)}
}

// Start begins drawing. Calling Start on a disabled spinner does nothing.
func (s *Spinner) Start(message string) {
	s.Set(message)
	if !s.enabled || s.stop != nil {
		return
	}
	s.stop, s.done = make(chan struct{}), make(chan struct{})
	go s.loop()
}

// Set replaces the status message. Safe to call from any goroutine.
func (s *Spinner) Set(message string) {
	s.mu.Lock()
	s.message = message
	s.mu.Unlock()
}

// Stop halts drawing and erases the status line, leaving the cursor at the
// start of a clean line for the report.
func (s *Spinner) Stop() {
	if s.stop == nil {
		return
	}
	close(s.stop)
	<-s.done
	s.stop = nil
}

func (s *Spinner) loop() {
	defer close(s.done)
	tick := time.NewTicker(spinnerTick)
	defer tick.Stop()
	for frame := 0; ; frame++ {
		s.mu.Lock()
		msg := truncate(s.message, s.width-4)
		s.mu.Unlock()
		fmt.Fprintf(s.w, "%s  %s %s", clearLine, s.color.paint(spinnerFrames[frame%len(spinnerFrames)], cyan), msg)

		select {
		case <-s.stop:
			fmt.Fprint(s.w, clearLine)
			return
		case <-tick.C:
		}
	}
}
