package platform

import (
	"strings"
	"testing"
)

// Captured on a GL-MT3000 joined to a 5 GHz network as a repeater.
const procWirelessFixture = `Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
   ra0: 0000   10.  -256   -44        0      0      0      0      0        0
apcli0: 0000   10.  -256   -44        0      0      0      0      0        0
apclix0: 0000  100.  -27   -44        0      0      0      0      0        0
`

func TestParseProcWireless(t *testing.T) {
	for iface, want := range map[string]int{"apclix0": -27, "apcli0": 0, "ra0": 0, "eth1": 0} {
		got, err := parseProcWireless(strings.NewReader(procWirelessFixture), iface)
		if err != nil || got != want {
			t.Errorf("%s: got %d, %v; want %d", iface, got, err, want)
		}
	}
}

func TestIwFreqMHz(t *testing.T) {
	cases := []struct {
		m    int32
		e    int16
		want int
	}{
		{149, 0, 5745},       // channel number
		{6, 0, 2437},         // channel number
		{5745, 6, 5745},      // 5745 * 10^6 Hz
		{2452000, 3, 2452},   // 2452000 * 10^3 Hz
		{574500000, 1, 5745}, // 574500000 * 10 Hz
	}
	for _, c := range cases {
		if got := iwFreqMHz(c.m, c.e); got != c.want {
			t.Errorf("iwFreqMHz(%d, %d) = %d, want %d", c.m, c.e, got, c.want)
		}
	}
}

func TestUplinkBand(t *testing.T) {
	for f, want := range map[int]string{2452: "2.4 GHz", 5745: "5 GHz", 5955: "6 GHz", 0: ""} {
		if got := (Uplink{FreqMHz: f}).Band(); got != want {
			t.Errorf("%d MHz: got %q, want %q", f, got, want)
		}
	}
}
