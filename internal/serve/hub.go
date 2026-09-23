package serve

import (
	"encoding/json"
	"sync"
)

// Event is one server-sent event.
type Event struct {
	Name string
	Data []byte // JSON
}

// subscriberBuffer is how many events a slow client may fall behind before
// it is dropped. A run produces about 15 events, so a healthy browser never
// gets near it.
const subscriberBuffer = 64

// maxSubscribers bounds open event streams; the page opens one per tab.
const maxSubscribers = 32

// Hub fans events out to every connected page.
type Hub struct {
	mu   sync.Mutex
	subs map[chan Event]struct{}
}

// NewHub returns an empty hub.
func NewHub() *Hub {
	return &Hub{subs: map[chan Event]struct{}{}}
}

// Subscribe registers a listener. The channel is closed when the listener
// is dropped for falling behind or when cancel is called. ok is false when
// too many listeners are connected.
func (h *Hub) Subscribe() (events <-chan Event, cancel func(), ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= maxSubscribers {
		return nil, nil, false
	}
	ch := make(chan Event, subscriberBuffer)
	h.subs[ch] = struct{}{}
	return ch, func() { h.drop(ch) }, true
}

func (h *Hub) drop(ch chan Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
}

// Publish sends an event to every listener without ever blocking. A
// listener whose buffer is full is dropped; the browser's EventSource
// reconnects and receives a fresh state snapshot, which is better than
// silently missing an event.
func (h *Hub) Publish(name string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	ev := Event{Name: name, Data: data}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}
