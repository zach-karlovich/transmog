package main

// Options, and what happens when one is wrong.
//
// Every command builds its options with newFlags and parses them with
// parseFlags. The help page of a command is written from those same
// options (help.go), so an option cannot exist without its line of help,
// and help cannot describe an option that is not there.
//
// A mistake gets one line that says what was wrong, with a suggestion when
// there is a near match, and one line that says where the help is. It does
// not get the whole help page.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
)

// flags is a flag set that remembers the order its options were added in,
// which is the order its help lists them in, and their one-letter forms.
type flags struct {
	*flag.FlagSet
	order []string          // long names, as added
	short map[string]string // long name to its one-letter form
}

func newFlags(name string) *flags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // every message is written here, in our words
	fs.Usage = func() {}
	return &flags{FlagSet: fs, short: map[string]string{}}
}

func (f *flags) StringVar(p *string, name, value, usage string) {
	f.FlagSet.StringVar(p, name, value, usage)
	f.order = append(f.order, name)
}

func (f *flags) String(name, value, usage string) *string {
	p := new(string)
	f.StringVar(p, name, value, usage)
	return p
}

func (f *flags) BoolVar(p *bool, name string, value bool, usage string) {
	f.FlagSet.BoolVar(p, name, value, usage)
	f.order = append(f.order, name)
}

func (f *flags) Bool(name string, value bool, usage string) *bool {
	p := new(bool)
	f.BoolVar(p, name, value, usage)
	return p
}

func (f *flags) IntVar(p *int, name string, value int, usage string) {
	f.FlagSet.IntVar(p, name, value, usage)
	f.order = append(f.order, name)
}

func (f *flags) DurationVar(p *time.Duration, name string, value time.Duration, usage string) {
	f.FlagSet.DurationVar(p, name, value, usage)
	f.order = append(f.order, name)
}

func (f *flags) Var(value flag.Value, name, usage string) {
	f.FlagSet.Var(value, name, usage)
	f.order = append(f.order, name)
}

// Short gives the option long a one-letter form that means the same.
func (f *flags) Short(letter, long string) {
	f.FlagSet.Var(f.Lookup(long).Value, letter, "short for --"+long)
	f.short[long] = letter
}

// given reports whether the option was on the command line, by either
// name.
func (f *flags) given(long string) bool {
	found := false
	f.Visit(func(fl *flag.Flag) { found = found || fl.Name == long || fl.Name == f.short[long] })
	return found
}

// parseFlags parses the options of one command. stop is true when the
// command should return code without doing anything: 0 after --help or the
// word help, with the command's help on standard output, and 2 after a
// mistake, with two lines about it on standard error.
func parseFlags(fs *flags, args []string, stdout, stderr io.Writer) (code int, stop bool) {
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		commandHelp(stdout, fs)
		return exitOK, true
	case err != nil:
		return mistake(stderr, fs.Name(), flagMistake(fs, err)), true
	case fs.NArg() > 0 && fs.Arg(0) == "help":
		// "transmog run help" asks for the same page as "transmog help run".
		// Nobody should have to remember which way round it goes.
		commandHelp(stdout, fs)
		return exitOK, true
	case fs.NArg() > 0:
		// A word the command does not take. Ignoring it would let a typing
		// slip start a run.
		return mistake(stderr, fs.Name(), fmt.Sprintf("%q is not expected here.", fs.Arg(0))), true
	}
	return exitOK, false
}

// mistake prints what was wrong with a command line and where its help
// is, and returns the exit code for it. command is "" for transmog itself.
func mistake(stderr io.Writer, command, what string) int {
	if command == "" {
		fmt.Fprintf(stderr, "transmog: %s\nRun \"transmog help\" for the list.\n", what)
		return exitUsage
	}
	fmt.Fprintf(stderr, "transmog %s: %s\nRun \"transmog help %s\" for its options.\n", command, what, command)
	return exitUsage
}

// flagMistake puts the flag package's error in plain words.
func flagMistake(fs *flags, err error) string {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		name = strings.TrimLeft(name, "-")
		what := fmt.Sprintf("there is no %s option.", dashes(name))
		if near := nearest(name, fs.order); near != "" {
			what += " Did you mean --" + near + "?"
		}
		return what
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return dashes(strings.TrimLeft(name, "-")) + " needs a value."
	}
	if rest, ok := strings.CutPrefix(msg, "invalid value "); ok {
		// invalid value "soon" for flag -interval: parse error
		if value, after, found := strings.Cut(rest, " for flag -"); found {
			name, _, _ := strings.Cut(after, ":")
			return fmt.Sprintf("%s does not take %s.", dashes(name), value)
		}
	}
	if rest, ok := strings.CutPrefix(msg, "invalid boolean value "); ok {
		if value, after, found := strings.Cut(rest, " for -"); found {
			name, _, _ := strings.Cut(after, ":")
			return fmt.Sprintf("%s does not take %s.", dashes(name), value)
		}
	}
	return msg + "."
}

// dashes writes an option as a person types it: -v, --json.
func dashes(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

// nearest is the candidate closest to word, when it is close enough to be
// a typing slip: "rnu" is "run", "jsn" is "json". "" when none is.
func nearest(word string, candidates []string) string {
	best, bestDist := "", 3
	for _, c := range candidates {
		if d := editDistance(word, c); d < bestDist {
			best, bestDist = c, d
		}
	}
	if bestDist > max(1, len(word)/2) {
		return ""
	}
	return best
}

// editDistance counts the single-letter changes between a and b: a letter
// added, dropped or replaced, or two neighbors swapped.
func editDistance(a, b string) int {
	prev2 := make([]int, len(b)+1)
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(b)]
}

// configFlag adds --config. Its value is read with configFile, once the
// options are parsed. The flag package is not given the default, which it
// would print in full: help shows it as a person would type it
// (~/.config/...), without the account name.
func configFlag(fs *flags) {
	fs.String("config", "", "`file` Settings file (default "+shown(defaultConfigPath())+")")
}

// configFile is the config to load, once fs is parsed: the file --config
// named, or the default. explicit says which.
func configFile(fs *flags) (path string, explicit bool) {
	if fs.given("config") {
		return fs.Lookup("config").Value.String(), true
	}
	return defaultConfigPath(), false
}
