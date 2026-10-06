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
    "TailscaleIPs": ["100.90.1.2", "fd7a:115c:a1e0::1"],
    "PrimaryRoutes": ["192.168.8.0/24"]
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
	if len(s.PrimaryRoutes) != 1 || s.PrimaryRoutes[0] != netip.MustParsePrefix("192.168.8.0/24") {
		t.Errorf("primary routes: %v", s.PrimaryRoutes)
	}
	if !s.ExitNodeOnline || len(s.ExitNode) != 2 || s.ExitNode[0] != netip.MustParseAddr("100.64.0.20") {
		t.Errorf("exit node: %v online=%v", s.ExitNode, s.ExitNodeOnline)
	}
}

func TestParseTailscalePeers(t *testing.T) {
	doc := `{"Peer":{"k1":{"HostName":"exit-node","TailscaleIPs":["100.64.0.20"],"Online":true,"ExitNode":true,"CurAddr":"203.0.113.7:41641"},
	"k2":{"HostName":"air","TailscaleIPs":["100.64.0.30","fd7a:115c:a1e0::3"],"Online":false,"CurAddr":""}}}`
	ps, err := ParseTailscalePeers(strings.NewReader(doc))
	if err != nil || len(ps) != 2 || ps[0].HostName != "air" || ps[0].Online || len(ps[0].Addrs) != 2 || !ps[1].Online {
		t.Fatalf("got %+v %v", ps, err)
	}
	if !ps[1].ExitNode || ps[1].CurAddr != netip.MustParseAddrPort("203.0.113.7:41641") || ps[0].CurAddr.IsValid() {
		t.Errorf("exit node endpoint: %+v", ps)
	}
}

func TestParseTailscaleStatusKeyExpiry(t *testing.T) {
	s, err := ParseTailscaleStatus(strings.NewReader(`{"BackendState":"Running","Self":{"KeyExpiry":"2026-12-01T00:00:00Z"}}`))
	if err != nil || s.KeyExpiry.Year() != 2026 || s.KeyExpiry.Month() != 12 {
		t.Fatalf("got %+v %v", s, err)
	}
	s, _ = ParseTailscaleStatus(strings.NewReader(`{"BackendState":"Running","Self":{}}`))
	if !s.KeyExpiry.IsZero() {
		t.Errorf("tagged node: %v", s.KeyExpiry)
	}
}

func TestParseTailscalePrefs(t *testing.T) {
	p, err := ParseTailscalePrefs(strings.NewReader(`{"WantRunning":true,"AdvertiseRoutes":["192.168.8.0/24","172.20.10.0/28","junk"]}`))
	if err != nil || !p.WantRunning || len(p.AdvertiseRoutes) != 2 || p.AdvertiseRoutes[1] != netip.MustParsePrefix("172.20.10.0/28") {
		t.Fatalf("got %+v %v", p, err)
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

	// One snapshot reads status and peers from the same answer.
	snap := ReadTailscale(context.Background(), sock)
	if snap.Err != nil || snap.Absent || !snap.Running() || len(snap.Status.ExitNode) == 0 {
		t.Errorf("snapshot: %+v", snap)
	}
	missing := ReadTailscale(context.Background(), filepath.Join(t.TempDir(), "missing.sock"))
	if !missing.Absent || missing.Err == nil || missing.Running() {
		t.Errorf("no socket means no tailscaled: %+v", missing)
	}
}

func TestTailscaleStateExitEndpoint(t *testing.T) {
	s := TailscaleState{Peers: []TailscalePeer{
		{HostName: "other", Online: true, CurAddr: netip.MustParseAddrPort("198.51.100.9:41641")},
		{HostName: "exit", Online: true, ExitNode: true, CurAddr: netip.MustParseAddrPort("203.0.113.7:41641")},
	}}
	if got := s.ExitEndpoint(); got != netip.MustParseAddr("203.0.113.7") {
		t.Errorf("got %v", got)
	}
	if (TailscaleState{}).ExitEndpoint().IsValid() {
		t.Error("no peers, no endpoint")
	}
}
