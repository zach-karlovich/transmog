package serve

import (
	"sync"
	"time"
)

// Intent is what the router is set to do right now, read every few seconds
// between runs. A report says what was true when it ran; the intent says
// whether that still applies, so the page never calls a router protected
// after someone switched it to direct.
type Intent struct {
	// Profile is what each run expects, resolved from GL's exit node
	// setting as a run resolves it: "home" (an exit node is set), "direct",
	// or "none" (Tailscale off in GL and no tunnel in config).
	Profile string `json:"profile"`
	// Switch is where the side switch points: "home" (away from the dot),
	// "direct" (toward it), or "" when unknown or not wired to transmog.
	Switch string `json:"switch,omitempty"`
	// Moving is the profile the switch just asked for while GL is still
	// applying it, "" otherwise.
	Moving string `json:"moving,omitempty"`
	// Since is when Profile or Moving last changed.
	Since time.Time `json:"since,omitzero"`
}

// IntentBox holds the current intent and tells every page when it changes.
type IntentBox struct {
	mu  sync.Mutex
	cur *Intent
	hub *Hub
	now func() time.Time
}

// NewIntentBox returns an empty box: the intent is unknown until Set.
func NewIntentBox(hub *Hub) *IntentBox {
	return &IntentBox{hub: hub, now: time.Now}
}

// Get returns the current intent, or nil when it is unknown.
func (b *IntentBox) Get() *Intent {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cur == nil {
		return nil
	}
	c := *b.cur
	return &c
}

// Set records a fresh reading and publishes an "intent" event if anything
// changed. Since is kept unless the profile or the move changed.
func (b *IntentBox) Set(in Intent) {
	b.mu.Lock()
	prev := b.cur
	switch {
	case prev == nil || prev.Profile != in.Profile || prev.Moving != in.Moving:
		in.Since = b.now().UTC()
	default:
		in.Since = prev.Since
	}
	if prev != nil && *prev == in {
		b.mu.Unlock()
		return
	}
	b.cur = &in
	b.mu.Unlock()
	b.hub.Publish("intent", in)
}
