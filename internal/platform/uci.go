package platform

// A reader for OpenWrt's UCI config files (/etc/config/*). They are plain
// text written by uci itself, so reading them needs no `uci` binary. No build
// tag: the parser is tested on every development platform.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// UCISection is one `config <type> ['<name>']` block.
type UCISection struct {
	Type string
	Name string // "" for anonymous sections such as firewall zones
	// Options holds `option` values (one element) and `list` values (one
	// element per line), keyed by option name.
	Options map[string][]string
}

// Get returns the first value of an option, or "".
func (s UCISection) Get(key string) string {
	if v := s.Options[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// ParseUCI parses a UCI config file. Comments and blank lines are skipped.
// An option before any section, or an unterminated quote, is an error.
func ParseUCI(r io.Reader) ([]UCISection, error) {
	var out []UCISection
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words, err := uciWords(line)
		if err != nil {
			return nil, fmt.Errorf("uci line %d: %w", n, err)
		}
		switch words[0] {
		case "config":
			s := UCISection{Options: map[string][]string{}}
			if len(words) > 1 {
				s.Type = words[1]
			}
			if len(words) > 2 {
				s.Name = words[2]
			}
			out = append(out, s)
		case "option", "list":
			if len(out) == 0 || len(words) < 2 {
				return nil, fmt.Errorf("uci line %d: %s outside a section", n, words[0])
			}
			val := ""
			if len(words) > 2 {
				val = words[2]
			}
			s := &out[len(out)-1]
			if words[0] == "option" {
				s.Options[words[1]] = []string{val}
			} else {
				s.Options[words[1]] = append(s.Options[words[1]], val)
			}
		}
	}
	return out, sc.Err()
}

// uciWords splits a line into words, honoring single and double quotes.
// Outside single quotes a backslash takes the next character literally,
// which is how uci writes an apostrophe:
//
//	option ssid 'Joe'\''s Cafe'
func uciWords(line string) ([]string, error) {
	var words []string
	var cur strings.Builder
	var quote rune
	inWord, escaped := false, false
	for _, c := range line {
		switch {
		case escaped:
			cur.WriteRune(c)
			escaped, inWord = false, true
		case c == '\\' && quote != '\'':
			escaped = true
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(c)
		case c == '\'' || c == '"':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(c)
			inWord = true
		}
	}
	if quote != 0 || escaped {
		return nil, fmt.Errorf("unterminated quote")
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

// ReadUCI parses /etc/config/<name>.
func ReadUCI(name string) ([]UCISection, error) {
	f, err := os.Open("/etc/config/" + name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseUCI(f)
}
