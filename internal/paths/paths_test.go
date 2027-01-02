package paths

import (
	"errors"
	"testing"
)

func env(goos, home string, vars map[string]string) Env {
	return Env{
		GOOS:   goos,
		Getenv: func(k string) string { return vars[k] },
		Home: func() (string, error) {
			if home == "" {
				return "", errors.New("no home")
			}
			return home, nil
		},
	}
}

// The per-user locations are pinned: once people have files there, moving
// them means looking in both places for good.
func TestUserLocations(t *testing.T) {
	cases := []struct {
		name          string
		env           Env
		config, state string
	}{
		{"macOS", env("darwin", "/Users/sam", nil),
			"/Users/sam/.config/transmog/config.json", "/Users/sam/.local/state/transmog"},
		{"Linux", env("linux", "/home/sam", nil),
			"/home/sam/.config/transmog/config.json", "/home/sam/.local/state/transmog"},
		{"a home that ends in a slash", env("linux", "/home/sam/", nil),
			"/home/sam/.config/transmog/config.json", "/home/sam/.local/state/transmog"},
		{"a home that is the root directory", env("linux", "/", nil),
			"/.config/transmog/config.json", "/.local/state/transmog"},
		{"XDG variables move both", env("linux", "/home/sam", map[string]string{"XDG_CONFIG_HOME": "/cfg/", "XDG_STATE_HOME": "/state"}),
			"/cfg/transmog/config.json", "/state/transmog"},
		{"XDG on macOS too", env("darwin", "/Users/sam", map[string]string{"XDG_CONFIG_HOME": "/cfg"}),
			"/cfg/transmog/config.json", "/Users/sam/.local/state/transmog"},
		{"a relative XDG path is ignored", env("linux", "/home/sam", map[string]string{"XDG_CONFIG_HOME": "cfg", "XDG_STATE_HOME": "./state"}),
			"/home/sam/.config/transmog/config.json", "/home/sam/.local/state/transmog"},
		{"Windows", env("windows", `C:\Users\sam`, map[string]string{"AppData": `C:\Users\sam\AppData\Roaming`, "LocalAppData": `C:\Users\sam\AppData\Local`}),
			`C:\Users\sam\AppData\Roaming\transmog\config.json`, `C:\Users\sam\AppData\Local\transmog`},
		{"Windows ignores XDG", env("windows", `C:\Users\sam`, map[string]string{"AppData": `C:\A`, "LocalAppData": `C:\L`, "XDG_CONFIG_HOME": "/cfg", "XDG_STATE_HOME": "/state"}),
			`C:\A\transmog\config.json`, `C:\L\transmog`},
	}
	for _, c := range cases {
		if got, err := c.env.UserConfig(); err != nil || got != c.config {
			t.Errorf("%s: config %q %v, want %q", c.name, got, err, c.config)
		}
		if got, err := c.env.UserState(); err != nil || got != c.state {
			t.Errorf("%s: state %q %v, want %q", c.name, got, err, c.state)
		}
	}
}

// With nothing to go by there is an error, never a path made from an empty
// string (which would land in the current directory or at the root).
func TestUserLocationsUnknown(t *testing.T) {
	for name, e := range map[string]Env{
		"no home":           env("linux", "", nil),
		"Windows, no vars":  env("windows", `C:\Users\sam`, nil),
		"macOS, no home":    env("darwin", "", map[string]string{"XDG_CONFIG_HOME": "relative"}),
		"home is the empty": {GOOS: "linux", Getenv: func(string) string { return "" }, Home: func() (string, error) { return "", nil }},
	} {
		if got, err := e.UserConfig(); err == nil {
			t.Errorf("%s: config %q, want an error", name, got)
		}
		if got, err := e.UserState(); err == nil {
			t.Errorf("%s: state %q, want an error", name, got)
		}
	}
}

func TestConfig(t *testing.T) {
	const user = "/home/sam/.config/transmog/config.json"
	laptop := env("linux", "/home/sam", nil)
	has := func(paths ...string) func(string) bool {
		return func(p string) bool {
			for _, x := range paths {
				if x == p {
					return true
				}
			}
			return false
		}
	}
	cases := []struct {
		name   string
		env    Env
		router bool
		exists func(string) bool
		want   string
	}{
		// The router: exactly as before the per-user file existed.
		{"router over ssh", laptop, true, has(RouterConfig), RouterConfig},
		{"router, a local file wins", laptop, true, has(LocalConfig, RouterConfig), LocalConfig},
		{"router, nothing: the note names the local file", laptop, true, has(), LocalConfig},
		{"router never reads a per-user file", laptop, true, has(user), LocalConfig},

		// A computer.
		{"repository checkout", laptop, false, has(LocalConfig, user, RouterConfig), LocalConfig},
		{"per-user file", laptop, false, has(user, RouterConfig), user},
		{"installed file, as before", laptop, false, has(RouterConfig), RouterConfig},
		{"nothing: the note names the per-user file", laptop, false, has(), user},
		{"no home: as before", env("linux", "", nil), false, has(RouterConfig), RouterConfig},
		{"no home, nothing: the local file", env("linux", "", nil), false, has(), LocalConfig},
	}
	for _, c := range cases {
		if got := c.env.Config(c.router, c.exists); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestDisplay(t *testing.T) {
	mac := env("darwin", "/Users/sam", nil)
	for path, want := range map[string]string{
		"/Users/sam/.config/transmog/config.json": "~/.config/transmog/config.json",
		"/Users/samantha/config.json":             "/Users/samantha/config.json", // another account, not a prefix match
		"/Users/sam":                              "/Users/sam",
		"/etc/transmog/config.json":               "/etc/transmog/config.json",
		"config.local.json":                       "config.local.json",
	} {
		if got := mac.Display(path); got != want {
			t.Errorf("%s: got %s, want %s", path, got, want)
		}
	}
	if got := env("darwin", "/Users/sam/", nil).Display("/Users/sam/.config/transmog/config.json"); got != "~/.config/transmog/config.json" {
		t.Errorf("a home that ends in a slash: got %s", got)
	}
	win := env("windows", `C:\Users\sam`, nil)
	if p := `C:\Users\sam\AppData\Roaming\transmog\config.json`; win.Display(p) != p {
		t.Errorf("Windows paths are shown whole, got %s", win.Display(p))
	}
	for name, e := range map[string]Env{"no home": env("linux", "", nil), "home is /": env("linux", "/", nil)} {
		if p := "/etc/transmog/config.json"; e.Display(p) != p {
			t.Errorf("%s: got %s", name, e.Display(p))
		}
	}
}
