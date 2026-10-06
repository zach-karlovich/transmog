package checks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// The router's wireless config as GL fw 4.8.1 writes it (trimmed, dummy keys).
const berylWireless = `
config wifi-device 'mt798111'
	option disabled '0'
config wifi-device 'mt798112'
	option disabled '0'
config wifi-iface 'wifi2g'
	option device 'mt798111'
	option mode 'ap'
	option network 'lan'
	option encryption 'psk2'
	option key 'correct-horse-battery'
config wifi-iface 'wifi5g'
	option device 'mt798112'
	option mode 'ap'
	option network 'lan'
	option encryption 'psk2'
	option key 'correct-horse-battery'
config wifi-iface 'guest2g'
	option device 'mt798111'
	option mode 'ap'
	option network 'guest'
	option encryption 'psk2'
	option key 'guest-passphrase'
	option disabled '1'
	option isolate '1'
config wifi-iface 'sta'
	option device 'mt798112'
	option mode 'sta'
	option network 'wwan'
	option encryption 'none'
`

func runWiFi(t *testing.T, text string) Outcome {
	return WiFiSecurity{ReadWireless: func() ([]platform.UCISection, error) { return uci(t, text), nil }}.Run(context.Background())
}

func TestWiFiSecurity(t *testing.T) {
	// The uplink (sta) to an open hotel network is not the router's own Wi-Fi.
	if o := runWiFi(t, berylWireless); o.Status != Pass || o.Value != "2 access points secured" {
		t.Fatalf("router defaults: %+v", o)
	}
	tests := []struct {
		name, from, to string
		want           Status
		detail         string
	}{
		{"open", "option encryption 'psk2'\n\toption key 'correct-horse-battery'\nconfig wifi-iface 'wifi5g'", "option encryption 'none'\nconfig wifi-iface 'wifi5g'", Fail, "wifi2g is open"},
		{"WPA1 allowed", "option encryption 'psk2'", "option encryption 'psk-mixed'", Warn, "allows WPA1"},
		{"short key", "option key 'correct-horse-battery'", "option key 'hunter2'", Warn, "shorter than 12"},
		{"WPS", "option network 'lan'", "option network 'lan'\n\toption wps_pushbutton '1'", Warn, "WPS on"},
		{"guest not isolated", "option disabled '1'\n\toption isolate '1'", "option isolate '0'", Warn, "does not isolate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := runWiFi(t, strings.Replace(berylWireless, tt.from, tt.to, 1))
			if o.Status != tt.want || !strings.Contains(o.Detail, tt.detail) {
				t.Fatalf("got %s %q", o.Status, o.Detail)
			}
			if strings.Contains(o.Detail, "hunter2") || strings.Contains(o.Detail, "correct-horse") {
				t.Fatal("a key leaked into the detail")
			}
		})
	}
	off := strings.ReplaceAll(berylWireless, "option disabled '0'", "option disabled '1'")
	if o := runWiFi(t, off); o.Status != Pass || o.Value != "Wi-Fi off" {
		t.Fatalf("radios off: %+v", o)
	}
	o := WiFiSecurity{ReadWireless: func() ([]platform.UCISection, error) { return nil, errors.New("no file") }}.Run(context.Background())
	if o.Status != Warn {
		t.Fatalf("unreadable: %+v", o)
	}
}
