package serve

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// Hooks receive live progress from a run. The pipeline calls them; any may
// be nil.
type Hooks struct {
	Started   func(ids []string)
	CheckDone func(checks.Result)
	Speed     func(phase string)
}

// RunFunc runs every check once (plus the speed test when asked) and
// returns the report. main wires it to the same pipeline `transmog run` uses.
type RunFunc func(ctx context.Context, speed bool, h Hooks) checks.Report

// Progress is the state of the run in flight, sent to pages that connect
// mid-run so they can draw it without waiting for the next event.
type Progress struct {
	Running   bool            `json:"running"`
	Speed     bool            `json:"speed"`
	Trigger   string          `json:"trigger,omitempty"`
	StartedAt time.Time       `json:"started_at,omitzero"`
	IDs       []string        `json:"ids,omitempty"`  // every check in this run, report order
	Done      []checks.Result `json:"done,omitempty"` // results so far, completion order
	Phase     string          `json:"phase,omitempty"`
}

func (p *Progress) clone() Progress {
	c := *p
	c.IDs = append([]string(nil), p.IDs...)
	c.Done = append([]checks.Result(nil), p.Done...)
	return c
}

// ErrBusy is returned when a speed test is asked for while a plain run is
// in flight. (A plain request during any run simply joins it.)
var ErrBusy = errors.New("a run is in progress")

// CooldownError is returned when a speed test, or a run asked for from the
// page, comes too soon after the last one.
type CooldownError struct {
	Retry time.Duration
	Speed bool // the speed test's cooldown, not the plain run's
}

func (e CooldownError) Error() string {
	wait := max(e.Retry.Round(time.Second), time.Second)
	if e.Speed {
		return fmt.Sprintf("speed test ran recently; try again in %s", wait)
	}
	return fmt.Sprintf("the checks just ran; try again in %s", wait)
}

// Runner makes sure only one run happens at a time and tells the hub about
// every step.
type Runner struct {
	run   RunFunc
	store *Store
	hub   *Hub
	base  context.Context // cancelled on shutdown
	now   func() time.Time
	// SpeedCooldown is the minimum gap between speed tests, which each move
	// 50-150 MB: protection against a double click burning hotel data.
	SpeedCooldown time.Duration
	// RunCooldown is the minimum gap between the end of one run and a
	// plain run asked for from the page (Request), so the button cannot
	// keep the router probing nonstop.
	RunCooldown time.Duration

	mu        sync.Mutex
	cur       *Progress
	done      chan struct{} // closed when cur finishes
	lastSpeed time.Time
	lastEnd   time.Time
}

// NewRunner returns a runner. ctx bounds every run.
func NewRunner(ctx context.Context, run RunFunc, store *Store, hub *Hub) *Runner {
	return &Runner{run: run, store: store, hub: hub, base: ctx, now: time.Now,
		SpeedCooldown: 2 * time.Minute, RunCooldown: 30 * time.Second}
}

// Request starts a run for the page's button. It is Trigger("button",
// speed), except that a plain run also waits out RunCooldown.
func (r *Runner) Request(speed bool) error { return r.trigger("button", speed, true) }

// Trigger starts a run unless one is already going, in which case a plain
// request joins it. trigger names the cause for the report and the page
// ("schedule", "button", "wan-up", "start").
func (r *Runner) Trigger(trigger string, speed bool) error { return r.trigger(trigger, speed, false) }

func (r *Runner) trigger(trigger string, speed, button bool) error {
	r.mu.Lock()
	if r.cur != nil {
		busy := speed && !r.cur.Speed
		r.mu.Unlock()
		if busy {
			return ErrBusy
		}
		return nil
	}
	if speed {
		if wait := r.lastSpeed.Add(r.SpeedCooldown).Sub(r.now()); !r.lastSpeed.IsZero() && wait > 0 {
			r.mu.Unlock()
			return CooldownError{Retry: wait, Speed: true}
		}
		r.lastSpeed = r.now()
	} else if button && !r.lastEnd.IsZero() {
		if wait := r.lastEnd.Add(r.RunCooldown).Sub(r.now()); wait > 0 {
			r.mu.Unlock()
			return CooldownError{Retry: wait}
		}
	}
	r.cur = &Progress{Running: true, Speed: speed, Trigger: trigger, StartedAt: r.now().UTC()}
	r.done = make(chan struct{})
	snapshot := r.cur.clone()
	r.mu.Unlock()

	r.hub.Publish("run-started", snapshot)
	go r.execute(speed)
	return nil
}

func (r *Runner) execute(speed bool) {
	report := r.run(r.base, speed, Hooks{
		Started: func(ids []string) {
			r.mu.Lock()
			r.cur.IDs = append([]string(nil), ids...)
			snapshot := r.cur.clone()
			r.mu.Unlock()
			r.hub.Publish("progress", snapshot)
		},
		CheckDone: func(res checks.Result) {
			r.mu.Lock()
			r.cur.Done = replaceOrAppend(r.cur.Done, res) // a recheck replaces the first attempt
			r.mu.Unlock()
			r.hub.Publish("check-done", res)
		},
		Speed: func(phase string) {
			r.mu.Lock()
			r.cur.Phase = phase
			r.mu.Unlock()
			r.hub.Publish("phase", phase)
		},
	})

	if err := r.store.Add(report); err != nil {
		log.Printf("transmog: store report: %v", err)
	}
	r.mu.Lock()
	r.cur = nil
	r.lastEnd = r.now()
	close(r.done)
	r.mu.Unlock()
	var point *SpeedPoint
	if p, ok := speedPointOf(report); ok {
		point = &p
	}
	r.hub.Publish("run-done", struct {
		Summary Summary       `json:"summary"`
		Report  checks.Report `json:"report"`
		Speed   *SpeedPoint   `json:"speed,omitempty"`
	}{Summarize(report), report, point})
}

// State returns the run in flight, or Running false.
func (r *Runner) State() Progress {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur == nil {
		return Progress{}
	}
	return r.cur.clone()
}

// TriggerAfter is Trigger for a cause that changes what a run would find: a
// saved setting, the exit node switched, the tunnel back. A run in flight
// may have read the state from before the change, and joining it would lose
// the change until the next scheduled run, so this waits for that run to
// end and then starts one. Several waiting causes share the one new run.
func (r *Runner) TriggerAfter(trigger string) {
	r.Wait()
	_ = r.Trigger(trigger, false)
}

// Wait blocks until the run in flight (if any) has finished and been stored.
func (r *Runner) Wait() {
	r.mu.Lock()
	done := r.done
	busy := r.cur != nil
	r.mu.Unlock()
	if busy {
		<-done
	}
}

// Loop runs once at start, then every interval, and whenever kick fires
// (SIGUSR1 from the WAN-up hotplug script). It returns when ctx is done.
// Scheduled runs never include the speed test.
func (r *Runner) Loop(ctx context.Context, interval time.Duration, kick <-chan struct{}) {
	_ = r.Trigger("start", false)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = r.Trigger("schedule", false)
		case <-kick:
			_ = r.Trigger("wan-up", false)
		}
	}
}

// replaceOrAppend puts res in place of an earlier result with the same ID,
// or at the end.
func replaceOrAppend(done []checks.Result, res checks.Result) []checks.Result {
	for i := range done {
		if done[i].ID == res.ID {
			done[i] = res
			return done
		}
	}
	return append(done, res)
}
