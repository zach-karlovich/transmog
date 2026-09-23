package platform

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

// Trimmed from a real `/localapi/v0/status?peers=false` answer.
const tailscaleStatusFixture = `{
  "Version": "1.80.3",
  "BackendState": "Running",
  "Self": {
    "HostName": "beryl",
    "DNSName": "beryl.tail1234.ts.net.",
    "TailscaleIPs": ["100.90.1.2", "fd7a:115c:a1e0::1"]
  },
  "ExitNodeStatus": {
    "ID": "nXXXX",
    "Online": true,
    "TailscaleIPs": ["100.64.0.20/32", "fd7a:115c:a1e0::2/128"]
  }
}`

func TestParseTailscaleStatus(t *testing.T) {
	s, err := ParseTailscaleStatus(strings.NewReader(tailscaleStatusFixture))
	if err != nil {
		t.Fatal(err)
	}
	if !s.Running() || s.DNSName != "beryl.tail1234.ts.net" || s.HostName != "beryl" {
		t.Errorf("identity: %+v", s)
	}
	if len(s.Addrs) != 2 || s.Addrs[0] != netip.MustParseAddr("100.90.1.2") {
		t.Errorf("addrs: %v", s.Addrs)
	}
	if !s.ExitNodeOnline || len(s.ExitNode) != 2 || s.ExitNode[0] != netip.MustParseAddr("100.64.0.20") {
		t.Errorf("exit node: %v online=%v", s.ExitNode, s.ExitNodeOnline)
	}
}

func TestParseTailscaleStatusNoExitNode(t *testing.T) {
	s, err := ParseTailscaleStatus(strings.NewReader(`{"BackendState":"Stopped","Self":null,"ExitNodeStatus":null}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Running() || len(s.ExitNode) != 0 {
		t.Errorf("got %+v", s)
	}
}

func TestReadTailscaleStatusOverSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ts.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "local-tailscaled.sock" || r.URL.Path != "/localapi/v0/status" {
			http.Error(w, "bad request", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(tailscaleStatusFixture))
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	s, err := ReadTailscaleStatus(context.Background(), sock)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Running() || len(s.ExitNode) == 0 {
		t.Errorf("got %+v", s)
	}
	if _, err := ReadTailscaleStatus(context.Background(), filepath.Join(t.TempDir(), "missing.sock")); err == nil {
		t.Error("a missing socket must be an error")
	}
}
