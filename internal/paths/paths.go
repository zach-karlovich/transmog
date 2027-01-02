// Package paths is the one place that decides where transmog keeps its
// files: the config, the reports of past runs and the journal.
//
// On the router they are where install.sh puts them. On a computer the
// config is a per-user file. A per-user state directory is decided here
// too, for what transmog writes itself, but nothing uses it yet: a laptop
// still keeps its reports in runs/ and its journal in memory.
//
//	macOS, Linux   ~/.config/transmog/config.json    ~/.local/state/transmog
//	Windows        %AppData%\transmog\config.json    %LocalAppData%\transmog
//
// On macOS and Linux, XDG_CONFIG_HOME and XDG_STATE_HOME move the two when
// they hold an absolute path. macOS follows the same convention as Linux,
// not ~/Library/Application Support: transmog is a command-line tool whose
// users type the path, and git and gh keep their settings the same way.
//
// These locations are hard to change once people have files in them.
package paths

import (
	"errors"
	"os"
	"runtime"
	"strings"
)

// Where the router keeps its files, and the names used in a checkout of the
// repository.
const (
	RouterConfig  = "/etc/transmog/config.json"
	RouterJournal = "/etc/transmog/journal.log"
	RouterRuns    = "/tmp/transmog" // RAM on OpenWrt; flash is precious

	// LocalConfig is looked up in the current directory: it is how a
	// checkout of the repository is run, and it is gitignored.
	LocalConfig = "config.local.json"
	// LocalRuns is where a laptop behind the travel router keeps its
	// reports, relative to the current directory.
	LocalRuns = "runs"
)

const app = "transmog"

// Env is what the per-user locations are worked out from. System is the
// real one; tests fill in their own.
type Env struct {
	GOOS   string
	Getenv func(string) string
	Home   func() (string, error)
}

// System reads the environment of this process.
func System() Env {
	return Env{GOOS: runtime.GOOS, Getenv: os.Getenv, Home: os.UserHomeDir}
}

// UserConfig is the per-user config file.
func (e Env) UserConfig() (string, error) {
	dir, err := e.base("AppData", "XDG_CONFIG_HOME", ".config")
	if err != nil {
		return "", err
	}
	return e.join(dir, app, "config.json"), nil
}

// UserState is the per-user directory for what transmog writes itself. It
// is not used yet: it is where serve will keep its reports and journal on a
// computer, decided now because a location is hard to move later.
func (e Env) UserState() (string, error) {
	dir, err := e.base("LocalAppData", "XDG_STATE_HOME", ".local", "state")
	if err != nil {
		return "", err
	}
	return e.join(dir, app), nil
}

// base is the directory a per-user location sits in: on Windows the one
// winVar names, elsewhere the one xdgVar names or, by default, fallback
// under the home directory.
func (e Env) base(winVar, xdgVar string, fallback ...string) (string, error) {
	if e.GOOS == "windows" {
		if dir := e.Getenv(winVar); dir != "" {
			return dir, nil
		}
		return "", errors.New("%" + winVar + "% is not set")
	}
	// A relative path in an XDG variable is invalid and ignored, as the
	// XDG Base Directory Specification says.
	if dir := e.Getenv(xdgVar); strings.HasPrefix(dir, "/") {
		return strings.TrimRight(dir, "/"), nil
	}
	home, err := e.home()
	if err != nil {
		return "", err
	}
	return e.join(append([]string{home}, fallback...)...), nil
}

// home is the home directory without a trailing separator, so that joining
// never doubles one: "/home/sam/" gives "/home/sam", and "/" gives "".
func (e Env) home() (string, error) {
	home, err := e.Home()
	if err != nil {
		return "", err
	}
	if home == "" {
		return "", errors.New("the home directory is not known")
	}
	return strings.TrimRight(home, e.sep()), nil
}

func (e Env) sep() string {
	if e.GOOS == "windows" {
		return `\`
	}
	return "/"
}

func (e Env) join(parts ...string) string {
	return strings.Join(parts, e.sep())
}

// Config is the config file to use when --config does not name one. The
// first that exists wins.
//
// On the router: LocalConfig in the current directory, then RouterConfig.
// Off the router: LocalConfig, then the per-user file, then RouterConfig.
//
// When none exists the answer is the file to create, so that the note about
// the missing config names it: the per-user file off the router, and
// LocalConfig on the router (as before this package existed) or when the
// per-user location cannot be worked out.
func (e Env) Config(router bool, exists func(string) bool) string {
	if exists(LocalConfig) {
		return LocalConfig
	}
	user, err := e.UserConfig()
	if router || err != nil {
		if exists(RouterConfig) {
			return RouterConfig
		}
		return LocalConfig
	}
	switch {
	case exists(user):
		return user
	case exists(RouterConfig):
		return RouterConfig
	}
	return user
}

// Display is path as shown to a person: a path under the home directory
// starts with ~, which is shorter and keeps the account name out of what
// the command line prints about its config, for when that gets pasted into
// a bug report. Windows paths are shown whole, since ~ means nothing to
// cmd.exe.
func (e Env) Display(path string) string {
	if e.GOOS == "windows" {
		return path
	}
	home, err := e.home()
	if err != nil || home == "" { // unknown, or the root directory
		return path
	}
	if rest, ok := strings.CutPrefix(path, home+"/"); ok {
		return "~/" + rest
	}
	return path
}
