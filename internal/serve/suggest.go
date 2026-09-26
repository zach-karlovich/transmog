package serve

import (
	"net/http"
	"sync"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// Suggestions holds the settings the latest run found out of date, with
// the values it detected (a changed home IP, a new resolver range, a new
// Plex machine ID). They are taken before public addresses are masked, so
// only the signed-in admin sees them, in Settings.
type Suggestions struct {
	mu   sync.Mutex
	list []checks.Suggestion
}

// Set replaces the suggestions with those of a new run.
func (s *Suggestions) Set(list []checks.Suggestion) {
	s.mu.Lock()
	s.list = list
	s.mu.Unlock()
}

// Get returns the current suggestions.
func (s *Suggestions) Get() []checks.Suggestion {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]checks.Suggestion(nil), s.list...)
}

// serveSuggestions answers the admin's Settings page.
func (h *Handler) serveSuggestions(w http.ResponseWriter, _ *http.Request) {
	list := h.site.Suggestions.Get()
	if list == nil {
		list = []checks.Suggestion{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"suggestions": list})
}
