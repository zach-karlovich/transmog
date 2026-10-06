package checks

// Tests for the tailnet checks: nas-ping, plex-identity, acl-blocked.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestNASPing(t *testing.T) {
	ok := func(context.Context, netip.Addr, int) (platform.PingResult, error) {
		return platform.PingResult{Method: platform.PingICMPUnprivileged, RTT: 42 * time.Millisecond}, nil
	}
	filtered := func(context.Context, netip.Addr, int) (platform.PingResult, error) {
		return platform.PingResult{Method: platform.PingICMPUnprivileged}, errors.New("i/o timeout")
	}
	pingMustNotRun := func(context.Context, netip.Addr, int) (platform.PingResult, error) {
		t.Error("ping must not run on a foreign network")
		return platform.PingResult{}, nil
	}

	tests := []struct {
		name  string
		c     NASPing
		want  Status
		value string
	}{
		{"reply", NASPing{Net: lanNet(), Proof: okProof(t), NAS: nasIP, Ping: ok}, Pass, "42ms (icmp-unprivileged)"},
		{"filtered ICMP is only a warn", NASPing{Net: lanNet(), Proof: okProof(t), NAS: nasIP, Ping: filtered}, Warn, "no reply (icmp-unprivileged)"},
		{"foreign network", NASPing{Net: hotelNet(), NAS: nasIP, Ping: pingMustNotRun}, Skip, ""},
		{"not configured", NASPing{Net: lanNet(), Ping: pingMustNotRun}, Skip, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.c.Run(context.Background())
			if got.Status != tt.want || got.Value != tt.value {
				t.Fatalf("got %s %q (%s)", got.Status, got.Value, got.Detail)
			}
		})
	}
}

// plexServer serves /identity with the given body on a loopback port and
// returns a PlexIdentity pointed at it.
func plexServer(t *testing.T, body string, machineID string) PlexIdentity {
	t.Helper()
	srv := serve(t, "plex", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/identity" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	})
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))
	return PlexIdentity{Net: lanNet(), Proof: &NASProof{Client: NewHTTPClient("tcp", time.Second), NAS: ap, MachineID: machineID}}
}

const plexBody = `<?xml version="1.0" encoding="UTF-8"?>
<MediaContainer size="0" claimed="1" machineIdentifier="abc123" version="1.41.0.1234"></MediaContainer>`

func TestPlexIdentity(t *testing.T) {
	tests := []struct {
		name, body, machineID string
		want                  Status
		detail                string
	}{
		{"pinned and matching", plexBody, "abc123", Pass, "expected machine identifier"},
		{"not pinned", plexBody, "", Pass, `set nas.plex_machine_id to "abc123"`},
		{"different server", plexBody, "zzz999", Fail, "different Plex server"},
		{"not plex", "<html>router login</html>", "", Fail, "not a Plex identity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := plexServer(t, tt.body, tt.machineID).Run(context.Background())
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q", got.Status, got.Detail)
			}
		})
	}
}

// At a tailnet node's own address a new machine ID is a Plex reset: health,
// with the new ID offered in Settings.
func TestPlexIdentityResetOnOwnNode(t *testing.T) {
	isOwnNode = func(netip.Addr) bool { return true }
	defer func() { isOwnNode = config.IsTailnet }()
	got := plexServer(t, plexBody, "zzz999").Run(context.Background())
	if got.Status != Warn || got.Impact != Health || got.Fix == nil || got.Fix.Key != "nas.plex_machine_id" ||
		!strings.Contains(got.Detail, "reinstalled or reset") {
		t.Fatalf("got %+v", got)
	}
}

func TestPlexIdentityUnreachableAndGuarded(t *testing.T) {
	c := plexServer(t, plexBody, "")
	c.Proof.NAS = netip.AddrPortFrom(c.Proof.NAS.Addr(), uint16(closedPort(t)))
	if got := c.Run(context.Background()); got.Status != Fail {
		t.Fatalf("closed port: got %s", got.Status)
	}
	c = plexServer(t, plexBody, "")
	c.Net = hotelNet()
	if got := c.Run(context.Background()); got.Status != Skip {
		t.Fatalf("foreign network: got %s", got.Status)
	}
}

// openListener accepts connections on loopback until the test ends.
func openListener(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// closedPort returns a loopback port with nothing listening (dials get RST).
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()
	ln.Close()
	return int(port)
}

// blackholeDialer simulates a Tailscale ACL drop for chosen targets: the dial
// hangs until its context expires. Everything else dials for real.
type blackholeDialer struct {
	drop map[netip.AddrPort]bool

	mu     sync.Mutex
	dialed []string
}

func (d *blackholeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, address)
	d.mu.Unlock()
	if d.drop[netip.MustParseAddrPort(address)] {
		<-ctx.Done()
		return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, address)
}

func TestACLBlocked(t *testing.T) {
	control := openListener(t)
	dropped := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 22)
	open := openListener(t)
	refused := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(closedPort(t)))

	tests := []struct {
		name    string
		control netip.AddrPort
		targets []netip.AddrPort
		want    Status
		value   string
		detail  string
	}{
		{"all dropped", control, []netip.AddrPort{dropped}, Pass, "1/1 blocked", "blocked"},
		{"reachable target", control, []netip.AddrPort{dropped, open}, Fail, "1/2 blocked", "REACHABLE"},
		{"refused means the ACL let it through", control, []netip.AddrPort{refused}, Warn, "0/1 blocked", "ACL permits"},
		{"control fails: inconclusive, not pass", dropped, []netip.AddrPort{dropped}, Warn, "inconclusive", "positive control"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ACLBlocked{
				Net:     lanNet(),
				Proof:   okProof(t),
				Dialer:  &blackholeDialer{drop: map[netip.AddrPort]bool{dropped: true}},
				Control: tt.control,
				Targets: tt.targets,
				Timeout: 100 * time.Millisecond,
			}
			got := c.Run(context.Background())
			if got.Status != tt.want || got.Value != tt.value || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q %q", got.Status, got.Value, got.Detail)
			}
		})
	}
}

// An offline host times out like a blocked one: it is not tested. A host
// whose known-open port does not answer either may be off: inconclusive.
func TestACLOfflineAndHostDown(t *testing.T) {
	control := openListener(t)
	up := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 22)
	off := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), 22)
	downCtl := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.3"), 8123)
	down := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.3"), 22)
	run := func(targets ...netip.AddrPort) Outcome {
		return ACLBlocked{
			Net: lanNet(), Proof: okProof(t), Control: control, Targets: targets, Timeout: 100 * time.Millisecond,
			Dialer:       &blackholeDialer{drop: map[netip.AddrPort]bool{up: true, off: true, down: true, downCtl: true}},
			Offline:      func(context.Context) map[netip.Addr]bool { return map[netip.Addr]bool{off.Addr(): true} },
			HostControls: map[netip.Addr]netip.AddrPort{down.Addr(): downCtl},
		}.Run(context.Background())
	}
	if got := run(up, off); got.Status != Pass || got.Value != "1/1 blocked, 1 offline" {
		t.Errorf("offline host: got %s %q", got.Status, got.Value)
	}
	if got := run(off); got.Status != Warn || !strings.Contains(got.Detail, "no target host was online") {
		t.Errorf("all offline: got %s %q", got.Status, got.Detail)
	}
	if got := run(down); got.Status != Warn || !strings.Contains(got.Detail, "may be off") {
		t.Errorf("host down: got %s %q", got.Status, got.Detail)
	}
}

// If the whole run's deadline expires, a dropped-looking dial is
// inconclusive, never a pass.
func TestACLRunDeadlineIsNotAPass(t *testing.T) {
	control := openListener(t)
	dropped := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 22)
	c := ACLBlocked{
		Net:     lanNet(),
		Proof:   okProof(t),
		Dialer:  &blackholeDialer{drop: map[netip.AddrPort]bool{dropped: true}},
		Control: control,
		Targets: []netip.AddrPort{dropped},
		Timeout: time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	got := c.Run(ctx)
	if got.Status == Pass || !strings.Contains(got.Detail, "run deadline") {
		t.Fatalf("got %s %q", got.Status, got.Detail)
	}
}

// On a foreign network nothing may be dialed at all.
func TestACLNeverDialsForeignNetwork(t *testing.T) {
	d := &blackholeDialer{}
	c := ACLBlocked{Net: hotelNet(), Dialer: d, Control: netip.AddrPortFrom(nasIP, 32400),
		Targets: []netip.AddrPort{netip.AddrPortFrom(nasIP, 22)}}
	if got := c.Run(context.Background()); got.Status != Skip {
		t.Fatalf("got %s", got.Status)
	}
	if len(d.dialed) != 0 {
		t.Fatalf("dialed %v on a foreign network", d.dialed)
	}
}

func TestACLSkips(t *testing.T) {
	if got := (ACLBlocked{Net: lanNet()}).Run(context.Background()); got.Status != Skip {
		t.Errorf("no targets: got %s", got.Status)
	}
	c := ACLBlocked{Net: lanNet(), Targets: []netip.AddrPort{netip.AddrPortFrom(nasIP, 22)}}
	if got := c.Run(context.Background()); got.Status != Skip || !strings.Contains(got.Detail, "positive control") {
		t.Errorf("no control: got %s %q", got.Status, got.Detail)
	}
}

// A host's known-open port is dialed only after the same guard as a target:
// one inside a tailnet route that is on this machine's own network would
// reach the local LAN, not home, so it is never dialed.
func TestACLHostControlIsGuarded(t *testing.T) {
	control := openListener(t)
	onLink := netip.MustParseAddr("192.168.50.10")
	n := lanNet()
	n.Locals = append(n.Locals, platform.LocalAddr{Interface: "en1", Addr: netip.MustParseAddr("192.168.50.5"),
		Prefix: netip.MustParsePrefix("192.168.50.0/24")})
	d := &blackholeDialer{}
	got := ACLBlocked{
		Net: n, Proof: okProof(t), Dialer: d, Control: control, Timeout: 100 * time.Millisecond,
		Targets:      []netip.AddrPort{netip.AddrPortFrom(onLink, 22)},
		HostControls: map[netip.Addr]netip.AddrPort{onLink: netip.AddrPortFrom(onLink, 5000)},
	}.Run(context.Background())
	for _, a := range d.dialed {
		if strings.HasPrefix(a, "192.168.50.") {
			t.Fatalf("dialed %s on the local network", a)
		}
	}
	if got.Status == Pass {
		t.Fatalf("got %s %q", got.Status, got.Detail)
	}
}
