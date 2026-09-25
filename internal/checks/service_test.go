package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// proofResult is a Prover with a fixed answer.
type proofResult struct{ err error }

func (p proofResult) Verify(context.Context) error { return p.err }

var loopback = netip.MustParseAddr("127.0.0.1")

// httpService serves body with status on loopback and returns its port.
func httpService(t *testing.T, status int, body string) int {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return int(netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://")).Port())
}

func svcCheck(spec config.Service) Service {
	spec.Addr = loopback
	spec.Host = loopback.String()
	if spec.Probe == config.ProbeHTTP {
		if spec.Path == "" {
			spec.Path = "/"
		}
		if spec.Status == 0 {
			spec.Status = 200
		}
	}
	return Service{
		Net: berylNet(), Proof: proofResult{}, Spec: spec,
		Client: NewHTTPClient("tcp", 2*time.Second), Dialer: &net.Dialer{},
	}
}

func TestServiceProbes(t *testing.T) {
	ha := httpService(t, 200, `{"name": "Home Assistant"}`)
	down := httpService(t, 503, "down")
	open := openListener(t)
	refused := closedPort(t)

	tests := []struct {
		name  string
		spec  config.Service
		want  Status
		value string
	}{
		{"http ok with text", config.Service{Name: "ha", Probe: "http", Port: ha, Contains: "Home Assistant"}, Pass, "200"},
		{"http text missing", config.Service{Name: "ha", Probe: "http", Port: ha, Contains: "Plex"}, Fail, "200, text missing"},
		{"http wrong status", config.Service{Name: "ha", Probe: "http", Port: down}, Fail, "503"},
		{"http expected non-200", config.Service{Name: "ha", Probe: "http", Port: down, Status: 503}, Pass, "503"},
		{"http nothing listening", config.Service{Name: "ha", Probe: "http", Port: refused}, Fail, "unreachable"},
		{"tcp open", config.Service{Name: "pi", Probe: "tcp", Port: int(open.Port())}, Pass, ""},
		{"tcp refused", config.Service{Name: "pi", Probe: "tcp", Port: refused}, Fail, "refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := svcCheck(tt.spec).Run(context.Background())
			if got.Status != tt.want || (tt.value != "" && got.Value != tt.value) {
				t.Fatalf("got %s %q (%s), want %s %q", got.Status, got.Value, got.Detail, tt.want, tt.value)
			}
		})
	}
}

func TestServiceGate(t *testing.T) {
	c := svcCheck(config.Service{Name: "pi", Probe: "tcp", Port: 22})
	c.Proof = proofResult{errors.New("a different Plex server answered")}
	if got := c.Run(context.Background()); got.Status != Skip || !strings.Contains(got.Detail, "could not be proven") {
		t.Fatalf("unproven path: %+v", got)
	}
	c = svcCheck(config.Service{Name: "pi", Probe: "tcp", Port: 22})
	c.Net = hotelNet() // loopback is not routed via the router here
	c.Net.SourceAddr = noRoute
	if got := c.Run(context.Background()); got.Status != Skip {
		t.Fatalf("no route: %+v", got)
	}
}

func TestServiceBlocked(t *testing.T) {
	control := openListener(t)
	dropped := netip.AddrPortFrom(loopback, 22)
	refused := closedPort(t)
	dialer := &blackholeDialer{drop: map[netip.AddrPort]bool{dropped: true}}

	run := func(port int, ctl netip.AddrPort) Outcome {
		c := svcCheck(config.Service{Name: "ssh", Probe: "blocked", Port: port})
		c.Dialer, c.Control, c.Timeout = dialer, ctl, 200*time.Millisecond
		return c.Run(context.Background())
	}
	if got := run(22, control); got.Status != Pass {
		t.Errorf("dropped with control up: %+v", got)
	}
	if got := run(int(control.Port()), control); got.Status != Fail {
		t.Errorf("reachable: %+v", got)
	}
	if got := run(refused, control); got.Status != Warn || got.Value != "refused" {
		t.Errorf("refused: %+v", got)
	}
	// The control itself dropped: a timeout proves nothing.
	if got := run(22, dropped); got.Status != Warn || got.Value != "inconclusive" {
		t.Errorf("control down: %+v", got)
	}
	if got := run(22, netip.AddrPort{}); got.Status != Skip {
		t.Errorf("no control: %+v", got)
	}
}

// Without Plex, the anchor service proves the path: it runs on the routing
// guard alone, and the others wait for its pinned text.
func TestServiceAnchorProof(t *testing.T) {
	good := httpService(t, 200, "Home Assistant")
	anchorSpec := config.Service{Name: "ha", Probe: "http", Port: good, Path: "/", Status: 200, Contains: "Home Assistant", Addr: loopback}
	proof := &ServiceProof{Client: NewHTTPClient("tcp", 2*time.Second), Spec: anchorSpec}

	anchor := svcCheck(anchorSpec)
	anchor.Proof, anchor.Anchor = proof, proof
	if got := anchor.Run(context.Background()); got.Status != Pass || !strings.Contains(got.Detail, "proves the path") {
		t.Fatalf("anchor: %+v", got)
	}
	other := svcCheck(config.Service{Name: "pi", Probe: "tcp", Port: int(openListener(t).Port())})
	other.Proof = proof
	if got := other.Run(context.Background()); got.Status != Pass {
		t.Fatalf("proven by anchor: %+v", got)
	}

	wrong := httpService(t, 200, "some other box")
	bad := &ServiceProof{Client: NewHTTPClient("tcp", 2*time.Second), Spec: config.Service{
		Name: "ha", Probe: "http", Port: wrong, Path: "/", Status: 200, Contains: "Home Assistant", Addr: loopback}}
	other.Proof = bad
	if got := other.Run(context.Background()); got.Status != Skip || !strings.Contains(got.Detail, "pinned") {
		t.Fatalf("wrong anchor: %+v", got)
	}
}

// A service that answers the router but not its LAN is named as such.
func TestServiceRouterOnly(t *testing.T) {
	ha := httpService(t, 200, "Home Assistant")
	c := svcCheck(config.Service{Name: "ha", Probe: "http", Port: ha, Contains: "Home Assistant"})
	c.Source = netip.MustParseAddr("192.0.2.1") // not ours: dialing from it fails, like a lost reply
	c.Client = NewHTTPClientFrom("tcp", 500*time.Millisecond, c.Source)
	c.RouterClient, c.RouterDialer = NewHTTPClient("tcp", 2*time.Second), &net.Dialer{}
	got := c.Run(context.Background())
	if got.Status != Fail || got.Value != "router only" || !strings.Contains(got.Detail, "cannot route replies") {
		t.Fatalf("got %+v", got)
	}
}
