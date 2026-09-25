package platform

// The uplink: which network the router (or laptop) is using to reach the
// internet, so a speed number can say where it was measured. The parsers
// here have no build tag, so their fixture tests run everywhere.

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Uplink describes the interface behind the default route.
type Uplink struct {
	Kind      string     // "wifi", "ethernet" or "" when unknown
	Interface string     // e.g. "apclix0"
	Gateway   netip.Addr // default gateway
	SSID      string     // Wi-Fi network name; "" when not Wi-Fi or unreadable
	FreqMHz   int        // Wi-Fi frequency; 0 when unknown
	SignalDBm int        // Wi-Fi signal; 0 when unknown
}

// Band names the Wi-Fi band from the frequency: "2.4 GHz", "5 GHz",
// "6 GHz", or "" when unknown.
func (u Uplink) Band() string {
	switch f := u.FreqMHz; {
	case f >= 2400 && f < 2500:
		return "2.4 GHz"
	case f >= 5150 && f < 5925:
		return "5 GHz"
	case f >= 5925 && f < 7125:
		return "6 GHz"
	}
	return ""
}

// channelMHz converts a Wi-Fi channel number to its center frequency.
// Drivers that report a channel instead of a frequency need this.
func channelMHz(ch int) int {
	switch {
	case ch == 14:
		return 2484
	case ch >= 1 && ch <= 13:
		return 2407 + 5*ch
	case ch >= 32 && ch <= 177:
		return 5000 + 5*ch
	}
	return 0
}

// iwFreqMHz decodes a wireless-extensions iw_freq (m * 10^e). Small values
// with e == 0 are channel numbers, as the WE spec allows.
func iwFreqMHz(m int32, e int16) int {
	if e == 0 && m > 0 && m < 1000 {
		return channelMHz(int(m))
	}
	f := float64(m)
	for ; e > 0; e-- {
		f *= 10
	}
	return int(f / 1e6)
}

// parseProcWireless reads the signal level of iface from /proc/net/wireless.
// Radios that are not associated report -256; that and a missing row give 0.
func parseProcWireless(r io.Reader, iface string) (int, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(name) != iface {
			continue
		}
		// status, link quality, signal level, noise, ...
		f := strings.Fields(rest)
		if len(f) < 3 {
			return 0, fmt.Errorf("wireless: short row for %s", iface)
		}
		level, err := strconv.ParseFloat(strings.TrimSuffix(f[2], "."), 64)
		if err != nil {
			return 0, fmt.Errorf("wireless: signal for %s: %w", iface, err)
		}
		if level <= -256 || level >= 0 {
			return 0, nil
		}
		return int(level), nil
	}
	return 0, sc.Err()
}
