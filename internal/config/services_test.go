package config

import (
	"strings"
	"testing"
)

// nasJSON gives the NAS that proves the path, so service rules are tested alone.
const nasJSON = `"nas": {"host": "100.64.0.10", "plex_machine_id": "abc"}`

func TestServiceValidation(t *testing.T) {
	svc := func(s string) string { return `{` + nasJSON + `, "services": [` + s + `]}` }
	tests := []struct {
		name, body, errHas string
	}{
		{"hostname", svc(`{"name": "pi", "host": "pi.local", "probe": "ping"}`), "hostnames are not accepted"},
		{"public host", svc(`{"name": "pi", "host": "8.8.8.8", "probe": "ping"}`), "refusing to probe"},
		{"hotel LAN host", svc(`{"name": "pi", "host": "10.20.0.1", "probe": "ping"}`), "refusing to probe"},
		{"unknown probe", svc(`{"name": "pi", "host": "100.64.0.20", "probe": "udp", "port": 53}`), "must be ping, tcp, http or blocked"},
		{"bad name", svc(`{"name": "My Pi", "host": "100.64.0.20", "probe": "ping"}`), "name must be"},
		{"empty name", svc(`{"host": "100.64.0.20", "probe": "ping"}`), "name must be"},
		{"duplicate name", svc(`{"name": "pi", "host": "100.64.0.20", "probe": "ping"}, {"name": "pi", "host": "100.64.0.21", "probe": "ping"}`), "name used twice"},
		{"tcp without port", svc(`{"name": "pi", "host": "100.64.0.20", "probe": "tcp"}`), "port 0"},
		{"port out of range", svc(`{"name": "pi", "host": "100.64.0.20", "probe": "tcp", "port": 70000}`), "port 70000"},
		{"ping with port", svc(`{"name": "pi", "host": "100.64.0.20", "probe": "ping", "port": 22}`), "not used by a ping"},
		{"http fields on tcp", svc(`{"name": "pi", "host": "100.64.0.20", "probe": "tcp", "port": 22, "path": "/"}`), "only apply to http"},
		{"relative path", svc(`{"name": "ha", "host": "100.64.0.20", "probe": "http", "port": 8123, "path": "api"}`), "must start with /"},
		{"bad status", svc(`{"name": "ha", "host": "100.64.0.20", "probe": "http", "port": 8123, "status": 42}`), "100 to 599"},
		{"long contains", svc(`{"name": "ha", "host": "100.64.0.20", "probe": "http", "port": 8123, "contains": "` + strings.Repeat("x", 65) + `"}`), "at most 64"},
		{"blocked without control", svc(`{"name": "ssh", "host": "100.64.0.20", "probe": "blocked", "port": 22}`), "positive control"},
		{"blocked and open", svc(`{"name": "ha", "host": "100.64.0.20", "probe": "tcp", "port": 22}, {"name": "ssh", "host": "100.64.0.20", "probe": "blocked", "port": 22}`), "cannot be both"},
		{"routed host without NAS route", `{"tailnet_routes": ["192.168.50.0/24"], ` + nasJSON + `, "services": [{"name": "pi", "host": "192.168.50.5", "probe": "ping"}]}`, "nothing proves that route"},
		{"no proof without NAS", `{"services": [{"name": "pi", "host": "100.64.0.20", "probe": "tcp", "port": 22}]}`, "contains"},
		{"unknown field", svc(`{"name": "pi", "host": "100.64.0.20", "probe": "ping", "timeout": 30}`), "unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, err := Load(writeConfig(t, tt.body))
			if err == nil || !strings.Contains(err.Error(), tt.errHas) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.errHas)
			}
		})
	}
}

func TestServicesLoad(t *testing.T) {
	body := `{"services": [
		{"name": "hass", "host": "100.64.0.20", "probe": "http", "port": 8123, "path": "/manifest.json", "contains": "Home Assistant"},
		{"name": "server-ssh", "host": "100.64.0.20", "probe": "blocked", "port": 22},
		{"name": "server", "host": "100.64.0.20", "probe": "ping"},
		{"name": "adguard", "host": "192.168.8.1", "probe": "tcp", "port": 3000}
	]}`
	cfg, _, _, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Services) != 4 || !cfg.Services[0].Addr.IsValid() || cfg.Services[0].Status != 200 {
		t.Fatalf("services: %+v", cfg.Services)
	}
	a, ok := cfg.ServiceAnchor()
	if !ok || a.Name != "hass" {
		t.Errorf("anchor: %+v %v", a, ok)
	}
}

// The anchor must be reachable only through the tailnet. A pinned service
// on the router loads, with a note that it proves nothing, and is no
// anchor; a pinned service on a tailnet address after it is.
func TestServiceAnchorNotOnRouter(t *testing.T) {
	router := `{"name": "admin", "host": "192.168.8.1", "probe": "http", "port": 80, "contains": "router"}`
	cfg, _, warnings, err := Load(writeConfig(t, `{"router_lan_ip": "192.168.8.1", "services": [`+router+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.ServiceAnchor(); ok {
		t.Error("the router became the anchor")
	}
	if s, ok := cfg.RouterAnchor(); !ok || s.Name != "admin" {
		t.Errorf("router anchor: %+v %v", s, ok)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], `services "admin"`) || !strings.Contains(warnings[0], "on the router") {
		t.Errorf("warnings: %q", warnings)
	}
	cfg, _, warnings, err = Load(writeConfig(t, `{"router_lan_ip": "192.168.8.1", "services": [`+router+`,
		{"name": "hass", "host": "100.64.0.20", "probe": "http", "port": 8123, "contains": "Home Assistant"}]}`))
	if err != nil || len(warnings) != 0 {
		t.Fatalf("%v %q", err, warnings)
	}
	if a, ok := cfg.ServiceAnchor(); !ok || a.Name != "hass" {
		t.Errorf("anchor: %+v %v", a, ok)
	}
	if _, ok := cfg.RouterAnchor(); ok {
		t.Error("a real anchor exists, yet a router anchor is reported")
	}
}
