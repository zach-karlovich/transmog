package main

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"
)

// Help that was asked for goes to standard output and exits 0, so it can be
// piped to a pager. Help after a mistake goes to standard error and exits 2.
func TestHelpWhenAsked(t *testing.T) {
	for _, args := range [][]string{
		{"help"}, {"-h"}, {"--help"}, {"-help"},
		{"help", "-h"}, {"help", "--help"}, {"help", "help"}, {"--help", "--help"},
	} {
		var out, errOut bytes.Buffer
		code := dispatch(args, &out, &errOut)
		if code != exitOK || errOut.Len() != 0 {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
		for _, c := range commands() {
			if !strings.Contains(out.String(), c.usage) {
				t.Errorf("%v: the usage lacks %q", args, c.name)
			}
		}
	}
}

// Every command answers --help, -h and `help <command>` the same way: its
// own usage line, then its flags. That holds off the router too, where this
// test runs: the router-only commands parse their flags before they say
// where they run. dispatch and the usage read one list (commands), so a
// command cannot be reachable without a usage line.
func TestHelpForEachCommand(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commands() {
		if seen[c.name] {
			t.Errorf("%s is listed twice", c.name)
		}
		seen[c.name] = true
		if !strings.HasPrefix(c.usage+" ", "transmog "+c.name+" ") {
			t.Errorf("%s: usage line %q does not start with the command", c.name, c.usage)
		}
		if c.name == "help" {
			continue // prints the whole usage: TestHelpWhenAsked
		}
		var want string
		for _, args := range [][]string{{c.name, "--help"}, {c.name, "-h"}, {"help", c.name}, {"--help", c.name}} {
			var out, errOut bytes.Buffer
			code := dispatch(args, &out, &errOut)
			if code != exitOK || errOut.Len() != 0 {
				t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
			}
			got := out.String()
			if !strings.HasPrefix(got, "usage: "+c.usage+"\n") {
				t.Errorf("%v: does not start with the command's usage line:\n%s", args, got)
			}
			if want == "" {
				want = got
			} else if got != want {
				t.Errorf("%v differs from %s --help:\n%s", args, c.name, got)
			}
		}
	}
	var out, errOut bytes.Buffer
	dispatch([]string{"run", "--help"}, &out, &errOut)
	for _, flag := range []string{"-config", "-expect", "-json", "-scope", "-speed", "-out", "-v"} {
		if !strings.Contains(out.String(), "  "+flag) {
			t.Errorf("run --help does not list %s:\n%s", flag, out.String())
		}
	}
	// version has no flags: its help is its usage line alone, not the version.
	out.Reset()
	if dispatch([]string{"version", "--help"}, &out, &errOut); out.String() != "usage: transmog version\n" {
		t.Errorf("version --help: %q", out.String())
	}
}

// A mistake still exits 2, says what was wrong first, and prints nothing on
// standard output (a script reading it must not take help for a result).
func TestHelpAfterAMistake(t *testing.T) {
	cases := []struct {
		args  []string
		first string // how standard error starts
		also  string // and what it goes on to show
	}{
		{nil, "usage: transmog run", "transmog help [command]"},
		{[]string{"rnu"}, `transmog: there is no "rnu" command`, "usage: transmog run"},
		{[]string{"help", "rnu"}, `transmog: there is no "rnu" command`, "usage: transmog run"},
		{[]string{"run", "--nope"}, "flag provided but not defined: -nope", "usage: transmog run"},
		{[]string{"serve", "--interval", "soon"}, `invalid value "soon" for flag -interval`, "usage: transmog serve"},
		{[]string{"demo", "--nope"}, "flag provided but not defined: -nope", "usage: transmog demo"},
		{[]string{"version", "--nope"}, "flag provided but not defined: -nope", "usage: transmog version"},
	}
	for _, c := range cases {
		var out, errOut bytes.Buffer
		code := dispatch(c.args, &out, &errOut)
		if code != exitUsage || out.Len() != 0 {
			t.Errorf("%v: exit %d, stdout %q", c.args, code, out.String())
		}
		if got := errOut.String(); !strings.HasPrefix(got, c.first) || !strings.Contains(got, c.also) {
			t.Errorf("%v: stderr should start with %q and show %q:\n%s", c.args, c.first, c.also, got)
		}
	}
}

// --config is read after parsing (configFile), because its default is kept
// from the flag package. Without it the default file is used; with it, the
// file it names, even when that is the empty string, which fails to load
// as it always did instead of quietly meaning "the default".
func TestConfigFile(t *testing.T) {
	cases := []struct {
		args     []string
		want     string
		explicit bool
	}{
		{nil, defaultConfigPath(), false},
		{[]string{"--config", "x.json"}, "x.json", true},
		{[]string{"--config", ""}, "", true},
	}
	for _, c := range cases {
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		configFlag(fs)
		if err := fs.Parse(c.args); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got, explicit := configFile(fs); got != c.want || explicit != c.explicit {
			t.Errorf("%v: got %q %v, want %q %v", c.args, got, explicit, c.want, c.explicit)
		}
	}
	if defaultConfigPath() == "" {
		t.Error("there is always a default config path, so that the note about a missing config names it")
	}

	// serve resolves it while parsing, so nothing after can forget to.
	var out, errOut bytes.Buffer
	if o, _, ok := parseServeFlags(nil, &out, &errOut); !ok || o.configPath != defaultConfigPath() {
		t.Errorf("serve without --config: %q %v, want the default %q", o.configPath, ok, defaultConfigPath())
	}
	if o, _, ok := parseServeFlags([]string{"--config", "x.json"}, &out, &errOut); !ok || o.configPath != "x.json" {
		t.Errorf("serve --config x.json: %q %v", o.configPath, ok)
	}
}

// A config error names its file the way the note does, so the account name
// does not come back in the line after it.
func TestShownIn(t *testing.T) {
	if got := shownIn("parse x.json: unexpected EOF", ""); got != "parse x.json: unexpected EOF" {
		t.Errorf("an empty path must change nothing, got %q", got)
	}
	path := "/nowhere/transmog/config.json"
	if got, want := shownIn("parse "+path+": unexpected EOF", path), "parse "+shown(path)+": unexpected EOF"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
