package serve

// The Settings view: the running config as the page shows it. Anyone who
// can open the page can read it, masked like the status page when
// page.mask_ips is on; changing it needs the router admin (see auth.go).

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
)

// ConfigSource gives the page the running config and, on the router, the
// means to change it.
type ConfigSource struct {
	Current func() *config.Config // nil: the Settings view is unavailable
	Path    string                // where it is saved, shown on the page
	// Apply switches the running service to a saved config and returns
	// notes for the page (for example "takes effect after a restart").
	// nil: the page is view-only.
	Apply func(*config.Config) []string
	// Test runs the service probes of a draft config once, without saving.
	Test func(context.Context, *config.Config) []checks.Result
	// ViewOnly, when Apply is nil, says why (shown on the page).
	ViewOnly string
}

// maxConfigBody bounds a posted config; real ones are a few KB.
const maxConfigBody = 64 << 10

type configView struct {
	Config   any       `json:"config"`
	Defaults any       `json:"defaults"`
	Path     string    `json:"path"`
	Masked   bool      `json:"masked"`
	Edit     editState `json:"edit"`
}

type editState struct {
	Available bool   `json:"available"` // this instance can save at all
	Reason    string `json:"reason,omitempty"`
	SignedIn  bool   `json:"signed_in"`
	Backup    bool   `json:"backup"` // a previous version can be restored
	// WeakHash: the admin password is stored as md5-crypt, so a sign-in
	// captured on a shared network is quick to guess offline. The page
	// suggests signing in over the tailnet or a trusted LAN.
	WeakHash bool `json:"weak_hash"`
}

func (h *Handler) editState(r *http.Request) editState {
	e := editState{SignedIn: h.auth.Session(r)}
	switch ok, why := h.auth.Available(); {
	case h.site.Config.Apply == nil && h.site.Config.ViewOnly != "":
		e.Reason = h.site.Config.ViewOnly
	case h.site.Config.Apply == nil:
		e.Reason = "this instance is view-only; edit " + h.site.Config.Path + " and restart"
	case !ok:
		e.Reason = why
	default:
		e.Available = true
		e.WeakHash = h.auth.WeakHash()
	}
	if _, err := os.Stat(h.site.Config.Path + ".bak"); err == nil {
		e.Backup = true
	}
	return e
}

func (h *Handler) serveConfig(w http.ResponseWriter, r *http.Request) {
	if h.site.Config.Current == nil {
		writeJSON(w, http.StatusNotFound, apiError{"no config on this instance"})
		return
	}
	cfg := h.site.Config.Current()
	edit := h.editState(r)
	// The admin sees and edits the real values; everyone else sees what
	// the status page shows.
	mask := cfg.Page.MaskIPs && !edit.SignedIn
	view := configView{Path: h.site.Config.Path, Masked: mask, Edit: edit}
	var err error
	if view.Config, err = plain(cfg, mask); err == nil {
		view.Defaults, err = plain(config.Default(), false)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{"encode config"})
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// plain turns a config into generic JSON (only the fields a user writes;
// parsed forms are json:"-"), masking public addresses in every string when
// asked.
func plain(c *config.Config, mask bool) (any, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if mask {
		v = maskStrings(v)
	}
	return v, nil
}

func maskStrings(v any) any {
	switch t := v.(type) {
	case string:
		return checks.MaskPublicIPs(t)
	case []any:
		for i := range t {
			t[i] = maskStrings(t[i])
		}
	case map[string]any:
		for k := range t {
			t[k] = maskStrings(t[k])
		}
	}
	return v
}

// requireAdmin wraps a handler that changes something.
func (h *Handler) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.site.Config.Apply == nil {
			writeJSON(w, http.StatusForbidden, apiError{"this instance is view-only"})
			return
		}
		if !h.auth.Session(r) {
			writeJSON(w, http.StatusUnauthorized, apiError{"sign in first"})
			return
		}
		next(w, r)
	}
}

// draftErrors is the answer to a config that does not validate: every
// problem at once, one per line, as config.Load reports them.
type draftErrors struct {
	Error  string   `json:"error"`
	Errors []string `json:"errors"`
}

// readDraft parses and validates a posted config.
func readDraft(w http.ResponseWriter, r *http.Request) ([]byte, *config.Config, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxConfigBody+1))
	if err != nil || len(raw) > maxConfigBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, apiError{"config too large"})
		return nil, nil, false
	}
	cfg, err := config.Parse(raw)
	if err != nil {
		var lines []string
		for _, l := range strings.Split(err.Error(), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		writeJSON(w, http.StatusUnprocessableEntity, draftErrors{Error: "the config has problems; nothing was saved", Errors: lines})
		return nil, nil, false
	}
	return raw, cfg, true
}

// saveConfig validates, keeps the old file as .bak, writes the new one
// (0600, atomically) and switches the service to it.
func (h *Handler) saveConfig(w http.ResponseWriter, r *http.Request) {
	raw, cfg, ok := readDraft(w, r)
	if !ok {
		return
	}
	path := h.site.Config.Path
	if old, err := os.ReadFile(path); err == nil {
		if err := writeFile0600(path+".bak", old); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{"keep the previous version: " + err.Error()})
			return
		}
	}
	if err := writeFile0600(path, pretty(raw)); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{"save: " + err.Error()})
		return
	}
	notes := h.site.Config.Apply(cfg)
	h.journal("settings", "settings saved from "+clientAddr(r))
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "notes": notes})
}

// revertConfig swaps the saved config with its .bak.
func (h *Handler) revertConfig(w http.ResponseWriter, r *http.Request) {
	path := h.site.Config.Path
	prev, err := os.ReadFile(path + ".bak")
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{"no previous version to restore"})
		return
	}
	cfg, err := config.Parse(prev)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError{"the previous version no longer validates: " + err.Error()})
		return
	}
	cur, _ := os.ReadFile(path)
	if err := writeFile0600(path, prev); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{"restore: " + err.Error()})
		return
	}
	if cur != nil {
		_ = writeFile0600(path+".bak", cur) // revert again = redo
	}
	notes := h.site.Config.Apply(cfg)
	h.journal("settings", "settings reverted from "+clientAddr(r))
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "notes": notes})
}

// testConfig runs a draft's service probes once, saving nothing.
func (h *Handler) testConfig(w http.ResponseWriter, r *http.Request) {
	_, cfg, ok := readDraft(w, r)
	if !ok {
		return
	}
	if h.site.Config.Test == nil {
		writeJSON(w, http.StatusNotImplemented, apiError{"testing is not available here"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, map[string]any{"results": h.site.Config.Test(ctx, cfg)})
}

func (h *Handler) journal(kind, text string) {
	if h.site.Journal != nil {
		h.site.Journal.Add(kind, text)
	}
}

func pretty(raw []byte) []byte {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return raw
	}
	return append(b, '\n')
}

// writeFile0600 writes through a temp file and a rename.
func writeFile0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil { // WriteFile keeps an existing file's mode
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func clientAddr(r *http.Request) string { return peerAddr(r) }

// ---- sign-in ------------------------------------------------------------

func (h *Handler) serveChallenge(w http.ResponseWriter, r *http.Request) {
	spec, nonce, err := h.auth.Challenge(clientAddr(r))
	switch {
	case errors.Is(err, ErrLocked):
		writeJSON(w, http.StatusTooManyRequests, apiError{err.Error()})
	case err != nil:
		writeJSON(w, http.StatusServiceUnavailable, apiError{err.Error()})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"salt": spec, "nonce": nonce})
	}
}

func (h *Handler) serveLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Nonce string `json:"nonce"`
		Proof string `json:"proof"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{"body must be {nonce, proof}"})
		return
	}
	token, err := h.auth.Login(req.Nonce, req.Proof, clientAddr(r), r.TLS != nil)
	var hold HoldError
	switch {
	case errors.As(err, &hold):
		// The nonce is still good: the page waits this long and sends the
		// same answer once more.
		w.Header().Set("Retry-After", strconv.Itoa(retrySeconds(hold.Wait)))
		writeJSON(w, http.StatusTooManyRequests, apiError{err.Error()})
	case errors.Is(err, ErrLocked):
		writeJSON(w, http.StatusTooManyRequests, apiError{err.Error()})
	case errors.Is(err, ErrNoAuth):
		writeJSON(w, http.StatusServiceUnavailable, apiError{err.Error()})
	case err != nil:
		writeJSON(w, http.StatusUnauthorized, apiError{err.Error()})
	default:
		http.SetCookie(w, sessionCookieFor(token, int(sessionMax.Seconds()), r.TLS != nil))
		writeJSON(w, http.StatusOK, map[string]bool{"signed_in": true})
	}
}

func (h *Handler) serveLogout(w http.ResponseWriter, r *http.Request) {
	h.auth.Logout(r)
	http.SetCookie(w, sessionCookieFor("", -1, r.TLS != nil))
	writeJSON(w, http.StatusOK, map[string]bool{"signed_in": false})
}
