package checks

// wifi-security: can a stranger join the router's own Wi-Fi?
//
// Everything else here assumes the LAN is yours. An open or WEP network, or
// WPS push-button pairing, lets anyone nearby (the next room) join it, reach
// every device and the router's admin page, and watch LAN traffic before it
// reaches the tunnel. The check reads /etc/config/wireless: each enabled
// access point's encryption, key length and WPS, and whether an enabled
// guest network isolates its clients. Keys are measured, never shown.
// Access points are named by their config section (wifi2g, guest5g), not
// their network name.
//
// A pass proves: every enabled access point uses WPA2 or WPA3 with a key of
// at least minWiFiKey characters, WPS is off, and any enabled guest network
// isolates clients (positive control: at least one access point was read,
// or the file shows Wi-Fi is off). A router without a wireless config has
// no Wi-Fi, and the check skips.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// minWiFiKey is the shortest passphrase not worth warning about; short WPA2
// passphrases fall to an offline guess of a captured handshake.
const minWiFiKey = 12

// WiFiSecurity inspects the router's own access points.
type WiFiSecurity struct {
	ReadWireless func() ([]platform.UCISection, error) // /etc/config/wireless
}

func (WiFiSecurity) Info() Info {
	return Info{ID: "wifi-security", Category: "router", Scope: ScopeRouter}
}

func (c WiFiSecurity) Run(context.Context) Outcome {
	const expected = "WPA2 or WPA3, a strong key, WPS off, guests isolated"
	sections, err := c.ReadWireless()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return skipped("no wireless config: this router has no Wi-Fi")
	case err != nil:
		return Outcome{Status: Warn, Value: "unreadable", Expected: expected, Detail: "wireless config unreadable: " + err.Error()}
	}
	radioOff := map[string]bool{}
	for _, s := range sections {
		if s.Type == "wifi-device" && s.Get("disabled") == "1" {
			radioOff[s.Name] = true
		}
	}

	status := Pass
	var aps, problems []string
	for _, s := range sections {
		if s.Type != "wifi-iface" || s.Get("mode") != "ap" || s.Get("disabled") == "1" || radioOff[s.Get("device")] {
			continue
		}
		name := orDefault(s.Name, "an access point")
		aps = append(aps, name)
		enc := strings.ToLower(s.Get("encryption"))
		switch {
		case enc == "" || enc == "none":
			status = Fail
			problems = append(problems, name+" is open: anyone nearby can join the LAN")
		case strings.HasPrefix(enc, "wep"):
			status = Fail
			problems = append(problems, name+" uses WEP, which is broken in minutes")
		case enc == "owe":
			status = Worst(status, Warn)
			problems = append(problems, name+" uses Enhanced Open: encrypted, but anyone can join")
		case strings.HasPrefix(enc, "psk2") || strings.HasPrefix(enc, "sae") || strings.HasPrefix(enc, "wpa2") || strings.HasPrefix(enc, "wpa3"):
			if strings.Contains(enc, "tkip") {
				status = Worst(status, Warn)
				problems = append(problems, name+" allows TKIP, which is weak; use CCMP (AES) only")
			}
		default: // psk, psk-mixed, wpa: WPA1 is allowed
			status = Worst(status, Warn)
			problems = append(problems, name+" allows WPA1 ("+enc+"); use WPA2 or WPA3 only")
		}
		if psk := strings.HasPrefix(enc, "psk") || strings.HasPrefix(enc, "sae"); psk && len(s.Get("key")) < minWiFiKey {
			status = Worst(status, Warn)
			problems = append(problems, fmt.Sprintf("%s has a key shorter than %d characters", name, minWiFiKey))
		}
		if s.Get("wps_pushbutton") == "1" || s.Get("wps_label") == "1" {
			status = Worst(status, Warn)
			problems = append(problems, name+" has WPS on: a button press or PIN lets a device join without the key")
		}
		if s.Get("network") == "guest" && s.Get("isolate") != "1" {
			status = Worst(status, Warn)
			problems = append(problems, name+" is a guest network that does not isolate its clients")
		}
	}

	if len(aps) == 0 {
		return Outcome{Status: Pass, Value: "Wi-Fi off", Expected: expected, Detail: "no enabled access point in the wireless config"}
	}
	value := fmt.Sprintf("%d access points secured", len(aps))
	detail := "checked " + strings.Join(aps, ", ")
	if status != Pass {
		value = fmt.Sprintf("%d problem(s) on %d access points", len(problems), len(aps))
		detail = joinDetail(strings.Join(problems, "; "), detail)
	}
	return Outcome{Status: status, Value: value, Expected: expected, Detail: detail}
}
