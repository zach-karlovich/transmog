package checks

import (
	"fmt"
	"time"
)

// PathChangeWindow is how long after the switch or the tunnel changes the
// traffic path a DNS hiccup is put down to that change.
const PathChangeWindow = time.Minute

// ExplainPathChange adds the likely cause to a dns-reliability result that
// warned or failed shortly after the path changed (what, at a time).
//
// Seen on a live router: flipping the switch moves the router's own traffic
// between the tunnel and the hotel link, which silently breaks AdGuard's
// open connections to its DNS servers. Until it notices and reconnects
// (about 20 s), some lookups get no answer. The result stays a health
// warning: devices did miss lookups. The note only says why.
func ExplainPathChange(r *Result, what string, at, started time.Time) {
	if r.ID != "dns-reliability" || (r.Status != Warn && r.Status != Fail) || at.IsZero() ||
		started.Before(at) || started.Sub(at) > PathChangeWindow {
		return
	}
	r.Detail = joinDetail(fmt.Sprintf("right after %s (%s): the path to AdGuard's DNS servers changed, which breaks its open "+
		"connections to them; it reconnects within about 20 s, and lookups fail until then", what, at.Local().Format("15:04")), r.Detail)
}
