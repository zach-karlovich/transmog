package platform

import (
	"net/netip"
	"strings"
	"testing"
)

// Shape of /etc/config/tailscale as GL firmware 4.8.1 writes it.
const glTailscaleFixture = `
config settings 'settings'
	option log_stderr '1'
	option port '41641'
	option lan_enabled '0'
	option enabled '1'
	option exit_node_ip '100.64.0.20'
	list note "two words"
	list note bare
`

func TestParseUCI(t *testing.T) {
	sections, err := ParseUCI(strings.NewReader(glTailscaleFixture +
		"\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'wwan'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sections) != 2 {
		t.Fatalf("got %d sections", len(sections))
	}
	s := sections[0]
	if s.Type != "settings" || s.Name != "settings" || s.Get("port") != "41641" {
		t.Fatalf("got %+v", s)
	}
	if got := s.Options["note"]; len(got) != 2 || got[0] != "two words" || got[1] != "bare" {
		t.Fatalf("lists: got %q", got)
	}
	z := sections[1]
	if z.Name != "" || z.Get("name") != "wan" || len(z.Options["network"]) != 2 {
		t.Fatalf("anonymous section: got %+v", z)
	}
	if s.Get("missing") != "" {
		t.Fatal("missing option must be empty")
	}
}

// uci writes an apostrophe by closing the quote, escaping it and opening
// the quote again. A network name with one used to fail the whole file.
func TestParseUCIEscapes(t *testing.T) {
	sections, err := ParseUCI(strings.NewReader("config wifi-iface 'sta'\n" +
		"\toption ssid 'Joe'\\''s Cafe'\n" +
		"\toption key \"say \\\"hi\\\"\"\n" +
		"\toption path 'C:\\dir'\n" +
		"\toption plain two\\ words\n"))
	if err != nil {
		t.Fatal(err)
	}
	for opt, want := range map[string]string{
		"ssid": "Joe's Cafe", "key": `say "hi"`, "path": `C:\dir`, "plain": "two words",
	} {
		if got := sections[0].Get(opt); got != want {
			t.Errorf("%s: got %q, want %q", opt, got, want)
		}
	}
}

func TestParseUCIErrors(t *testing.T) {
	for _, bad := range []string{"option enabled '1'\n", "config x\n\toption a 'open\n", "config x\n\toption a open\\\n"} {
		if _, err := ParseUCI(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestExitNodeIntent(t *testing.T) {
	sections, _ := ParseUCI(strings.NewReader(glTailscaleFixture))
	in, err := exitNodeIntent(sections)
	if err != nil || !in.Enabled || in.ExitNode != netip.MustParseAddr("100.64.0.20") {
		t.Fatalf("got %+v %v", in, err)
	}

	off, _ := ParseUCI(strings.NewReader("config settings 'settings'\n\toption enabled '1'\n\toption exit_node_ip ''\n"))
	in, err = exitNodeIntent(off)
	if err != nil || in.ExitNode.IsValid() {
		t.Fatalf("empty exit node: got %+v %v", in, err)
	}

	garbage, _ := ParseUCI(strings.NewReader("config settings 's'\n\toption exit_node_ip 'exit-node'\n"))
	if _, err := exitNodeIntent(garbage); err == nil {
		t.Fatal("a non-IP exit node must be an error")
	}
	if _, err := exitNodeIntent(nil); err == nil {
		t.Fatal("no settings section must be an error")
	}
}

// Excerpt of /sys/kernel/debug/gpio on a GL-MT3000.
const gpioFixture = `gpiochip0: GPIOs 455-511, parent: platform/1001f000.pinctrl, pinctrl_moore:
 gpio-455 (                    |switch              ) in  hi IRQ
 gpio-456 (                    |reset               ) in  hi IRQ
`

func TestParseSwitchGPIO(t *testing.T) {
	on, err := parseSwitchGPIO(strings.NewReader(gpioFixture))
	if err != nil || !on {
		t.Fatalf("hi: got %v %v", on, err)
	}
	on, err = parseSwitchGPIO(strings.NewReader(strings.Replace(gpioFixture, "|switch              ) in  hi", "|switch              ) in  lo", 1)))
	if err != nil || on {
		t.Fatalf("lo: got %v %v", on, err)
	}
	if _, err := parseSwitchGPIO(strings.NewReader(" gpio-456 ( |reset ) in hi IRQ\n")); err == nil {
		t.Fatal("no switch line must be an error")
	}
}
