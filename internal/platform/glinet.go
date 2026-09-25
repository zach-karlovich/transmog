package platform

// State that only GL.iNet firmware exposes: the side switch and the exit node
// the user asked for in the GL UI (or with the switch). Verified on a
// GL-MT3000 with firmware 4.8.1. No build tag, so the parsers are tested on
// every development platform; on other systems the files are absent and the
// readers return an error.

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

// gpioDebug lists every GPIO line with its label and level. The switch is
// labeled "switch"; reading debugfs needs no export and changes nothing.
const gpioDebug = "/sys/kernel/debug/gpio"

// SwitchOn reports the side switch position. On the MT3000 the line reads
// "hi" when the switch is away from the dot, which GL's button handler
// reports as "pressed" and passes to /etc/gl-switch.d scripts as "on".
func SwitchOn() (bool, error) {
	f, err := os.Open(gpioDebug)
	if err != nil {
		return false, fmt.Errorf("read switch: %w", err)
	}
	defer f.Close()
	return parseSwitchGPIO(f)
}

// parseSwitchGPIO finds the line labeled "switch", e.g.
// " gpio-455 (                    |switch              ) in  hi IRQ ".
func parseSwitchGPIO(r io.Reader) (bool, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		open, closing := strings.IndexByte(line, '('), strings.IndexByte(line, ')')
		if open < 0 || closing < open {
			continue
		}
		label := strings.TrimSpace(line[open+1 : closing])
		if i := strings.IndexByte(label, '|'); i >= 0 {
			label = strings.TrimSpace(label[i+1:])
		}
		if label != "switch" {
			continue
		}
		fields := strings.Fields(line[closing+1:]) // "in", "hi", "IRQ"
		if len(fields) >= 2 {
			switch fields[1] {
			case "hi":
				return true, nil
			case "lo":
				return false, nil
			}
		}
		return false, fmt.Errorf("switch line has no level: %q", strings.TrimSpace(line))
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	return false, fmt.Errorf("no GPIO labeled switch")
}

// SwitchFunc returns the script the side switch runs
// (switch-button.@main[0].func), "transmog" when it drives the exit node.
func SwitchFunc() (string, error) {
	sections, err := ReadUCI("switch-button")
	if err != nil {
		return "", fmt.Errorf("read switch settings: %w", err)
	}
	for _, s := range sections {
		if s.Type == "main" {
			return s.Get("func"), nil
		}
	}
	return "", nil
}

// ExitNodeIntent is the exit node GL is configured to use, from
// /etc/config/tailscale. It is what the user asked for, independent of
// whether tailscaled is currently honoring it.
type ExitNodeIntent struct {
	Enabled  bool       // tailscale.settings.enabled
	ExitNode netip.Addr // zero when no exit node is configured
}

// ReadExitNodeIntent reads GL's Tailscale settings.
func ReadExitNodeIntent() (ExitNodeIntent, error) {
	sections, err := ReadUCI("tailscale")
	if err != nil {
		return ExitNodeIntent{}, fmt.Errorf("read GL tailscale settings: %w", err)
	}
	return exitNodeIntent(sections)
}

func exitNodeIntent(sections []UCISection) (ExitNodeIntent, error) {
	for _, s := range sections {
		if s.Type != "settings" {
			continue
		}
		in := ExitNodeIntent{Enabled: s.Get("enabled") == "1"}
		if v := s.Get("exit_node_ip"); v != "" {
			a, err := netip.ParseAddr(v)
			if err != nil {
				return ExitNodeIntent{}, fmt.Errorf("exit_node_ip %q: %w", v, err)
			}
			in.ExitNode = a
		}
		return in, nil
	}
	return ExitNodeIntent{}, fmt.Errorf("no settings section in GL tailscale config")
}

// RouterModel returns the GL model name, e.g. "GL-MT3000", from
// /tmp/sysinfo/model ("GL.iNet GL-MT3000"); "" when unknown.
func RouterModel() string {
	b, err := os.ReadFile("/tmp/sysinfo/model")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(b)), "GL.iNet "))
}

// GLFirmware returns the GL firmware version from /etc/glversion, e.g.
// "4.8.1"; "" when this is not GL firmware.
func GLFirmware() string {
	b, err := os.ReadFile("/etc/glversion")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
