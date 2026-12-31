package platform

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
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
	doc := `{"Peer":{"k1":{"HostName":"exit-node","DNSName":"exit-node.tail1234.ts.net.","TailscaleIPs":["100.64.0.20"],"Online":true,"ExitNode":true,"CurAddr":"203.0.113.7:41641","UserID":1,"Tags":["tag:server"]},
	"k2":{"HostName":"annex","DNSName":"annex.tail5678.ts.net.","TailscaleIPs":["100.64.0.30","fd7a:115c:a1e0::3"],"Online":false,"CurAddr":"","UserID":2,"ShareeNode":true,"AltSharerUserID":3},
	"k3":{"HostName":"us-nyc-wg-301","DNSName":"us-nyc-wg-301.mullvad.ts.net.","TailscaleIPs":["100.64.0.40"],"Online":true,"ExitNodeOption":true,"UserID":4,"Location":{"Country":"USA","CountryCode":"US","City":"New York","CityCode":"NYC","Priority":100}},
	"k4":{"HostName":"plain","DNSName":"plain.tail1234.ts.net.","TailscaleIPs":["100.64.0.50"],"Online":true,"UserID":1,"Location":null}}}`
	ps, err := ParseTailscalePeers(strings.NewReader(doc))
	if err != nil || len(ps) != 4 || ps[0].HostName != "annex" || ps[0].Online || len(ps[0].Addrs) != 2 || !ps[1].Online {
		t.Fatalf("got %+v %v", ps, err)
	}
	if !ps[1].ExitNode || ps[1].CurAddr != netip.MustParseAddrPort("203.0.113.7:41641") || ps[0].CurAddr.IsValid() {
		t.Errorf("exit node endpoint: %+v", ps)
	}
	if ps[1].UserID != 1 || len(ps[1].Tags) != 1 || ps[1].ShareeNode || ps[1].AltSharerUserID != 0 || ps[0].UserID != 2 {
		t.Errorf("owners: %+v", ps)
	}
	if !ps[0].ShareeNode || ps[0].AltSharerUserID != 3 || ps[0].DNSName != "annex.tail5678.ts.net" || ps[1].DNSName != "exit-node.tail1234.ts.net" {
		t.Errorf("sharing: %+v", ps)
	}
	if !ps[3].Location || ps[1].Location || ps[2].Location {
		t.Errorf("location: %+v", ps)
	}
	s, err := ParseTailscaleStatus(strings.NewReader(`{"BackendState":"Running","Self":{"UserID":7,"Tags":["tag:router"]}}`))
	if err != nil || s.UserID != 7 || len(s.Tags) != 1 {
		t.Errorf("self owner: %+v %v", s, err)
	}
}

// Only this tailnet's own gear is probed: never a sharee node, a node
// shared in by another user, a Mullvad exit node or a name from another
// tailnet; from a user's router only that user's devices and the tailnet's
// tagged devices. Anything unknown is not ours.
func TestPeerOurs(t *testing.T) {
	const dns = "router.tail1234.ts.net"
	user := TailscaleStatus{UserID: 1, DNSName: dns}
	tagged := TailscaleStatus{UserID: 9, Tags: []string{"tag:router"}, DNSName: dns}
	noName := TailscaleStatus{UserID: 9, Tags: []string{"tag:router"}}
	mine := func(p TailscalePeer) TailscalePeer {
		if p.DNSName == "" {
			p.DNSName = "peer.tail1234.ts.net"
		}
		return p
	}
	cases := []struct {
		name string
		self TailscaleStatus
		peer TailscalePeer
		want bool
	}{
		{"own device", user, mine(TailscalePeer{UserID: 1}), true},
		{"own device, name in capitals", user, TailscalePeer{UserID: 1, DNSName: "Peer.TAIL1234.ts.net"}, true},
		{"another member's device", user, mine(TailscalePeer{UserID: 2}), false},
		{"tagged server", user, mine(TailscalePeer{UserID: 9, Tags: []string{"tag:server"}}), true},
		{"tagged router sees every member", tagged, mine(TailscalePeer{UserID: 2}), true},
		{"sharee node", user, mine(TailscalePeer{UserID: 1, ShareeNode: true}), false},
		{"sharee node, tagged router", tagged, mine(TailscalePeer{UserID: 2, ShareeNode: true}), false},
		{"shared in by another user", tagged, mine(TailscalePeer{UserID: 2, AltSharerUserID: 3}), false},
		{"mullvad exit node", tagged, mine(TailscalePeer{UserID: 2, Location: true}), false},
		{"mullvad name", tagged, TailscalePeer{UserID: 2, DNSName: "us-nyc-wg-301.mullvad.ts.net"}, false},
		{"foreign tailnet suffix", tagged, TailscalePeer{UserID: 2, DNSName: "laptop.tail5678.ts.net"}, false},
		{"peer without a name", tagged, TailscalePeer{UserID: 2}, false},
		{"peer with a single label", tagged, TailscalePeer{UserID: 2, DNSName: "nas"}, false},
		{"self without a name", noName, mine(TailscalePeer{UserID: 2}), false},
		{"owner unknown", TailscaleStatus{DNSName: dns}, mine(TailscalePeer{UserID: 2}), false},
		{"peer owner unknown", user, mine(TailscalePeer{}), false},
	}
	for _, c := range cases {
		if got := c.peer.Ours(c.self); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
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

func TestReadTailscaleCert(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ts.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	const pair = "-----BEGIN PRIVATE KEY-----\nMC4C\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/localapi/v0/cert/beryl.tail1234.ts.net" && r.URL.Query().Get("type") == "pair":
			_, _ = w.Write([]byte(pair))
		case r.URL.Path == "/localapi/v0/cert/nohttps.tail1234.ts.net":
			http.Error(w, "HTTPS is not enabled for this tailnet\nmore", http.StatusInternalServerError)
		default:
			http.Error(w, "bad request", http.StatusForbidden)
		}
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	got, err := ReadTailscaleCert(context.Background(), sock, "beryl.tail1234.ts.net")
	if err != nil || string(got) != pair {
		t.Fatalf("got %q %v", got, err)
	}
	_, err = ReadTailscaleCert(context.Background(), sock, "nohttps.tail1234.ts.net")
	if err == nil || !strings.Contains(err.Error(), "HTTPS is not enabled") || strings.Contains(err.Error(), "more") {
		t.Errorf("refusal must carry tailscaled's first line: %v", err)
	}
	if _, err := ReadTailscaleCert(context.Background(), sock, ""); err == nil {
		t.Error("no name must be an error")
	}
	if _, err := ReadTailscaleCert(context.Background(), sock, "x/../status"); err == nil {
		t.Error("a name with a path must be refused")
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

// A missing LocalAPI socket must be recognisable as "no tailscaled here":
// the link watcher tells it from a tailscaled that does not answer. The
// test and file names are short because a unix socket path is limited to
// about 100 bytes and macOS temporary directories are long.
func TestTailscaleSocketMissing(t *testing.T) {
	_, err := ReadTailscaleStatus(context.Background(), filepath.Join(t.TempDir(), "x"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("got %v", err)
	}
}
