package checks

// Tests for the on-link rule and the NAS identity proof that gates every
// probe beyond the identity request itself.

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/platform"
)

var routedNAS = netip.MustParseAddr("192.168.50.10")

func TestOnLinkDestinationIsNeverProbed(t *testing.T) {
	// At home, or at a hotel that reuses 192.168.50.0/24, the NAS address is
	// on the local network: it would never cross the tailnet.
	n := hotelNet()
	n.Locals = []platform.LocalAddr{{Interface: "en0", Addr: netip.MustParseAddr("192.168.50.38"),
		Prefix: netip.MustParsePrefix("192.168.50.0/24")}}
	n.SourceAddr = routeAll(netip.MustParseAddr("192.168.50.38"))

	p := n.PathTo(routedNAS)
	if !p.OnLink || p.Kind != PathOther {
		t.Fatalf("got %+v", p)
	}
	if g := n.guardOwnGear(routedNAS); g.allowed || !strings.Contains(g.reason, "local network") {
		t.Fatalf("got %+v", g)
	}
}

func TestRouterAddressOnLinkIsStillTheRouter(t *testing.T) {
	n := lanNet()
	n.Locals = []platform.LocalAddr{{Interface: "en0", Addr: laptopLAN, Prefix: netip.MustParsePrefix("192.168.8.0/24")}}
	if p := n.PathTo(routerIP); p.Kind != PathRouter {
		t.Fatalf("router_lan_ip must count as the router, got %+v", p)
	}
	if p := n.PathTo(netip.MustParseAddr("192.168.8.50")); p.Kind != PathOther {
		t.Fatalf("other LAN hosts are not ours, got %+v", p)
	}
}

// proofFor serves a Plex identity on loopback and returns a proof for it.
func proofFor(t *testing.T, body, machineID string) *NASProof {
	t.Helper()
	c := plexServer(t, body, machineID)
	return c.Proof
}

func TestNASProofVerify(t *testing.T) {
	ctx := context.Background()
	if err := proofFor(t, plexBody, "abc123").Verify(ctx); err != nil {
		t.Fatalf("matching id: %v", err)
	}
	if err := proofFor(t, plexBody, "zzz").Verify(ctx); err == nil || !strings.Contains(err.Error(), "different Plex server") {
		t.Fatalf("mismatch: %v", err)
	}
	if err := proofFor(t, plexBody, "").Verify(ctx); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("unpinned: %v", err)
	}
	if err := proofFor(t, "<html>portal</html>", "abc123").Verify(ctx); err != errNotPlex {
		t.Fatalf("not plex: %v", err)
	}
}

// The identity is fetched once per run, however many checks ask.
func TestNASProofFetchesOnce(t *testing.T) {
	hits := 0
	srv := serve(t, "plex", func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.Write([]byte(plexBody))
	})
	proof := &NASProof{Client: NewHTTPClient("tcp", time.Second),
		NAS: netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://")), MachineID: "abc123"}
	for i := 0; i < 3; i++ {
		proof.Verify(context.Background())
	}
	if hits != 1 {
		t.Fatalf("identity fetched %d times, want 1", hits)
	}
}

// With a wrong machine id (e.g. a router not yet on the tailnet forwarding
// 100.x to the carrier, where someone else answers), nothing else is pinged
// or dialed.
func TestProbesRequireProof(t *testing.T) {
	proof := proofFor(t, plexBody, "someone-else")
	n := lanNet()

	pinged := false
	ping := NASPing{Net: n, Proof: proof, NAS: proof.NAS.Addr(), PlexPort: 32400,
		Ping: func(context.Context, netip.Addr, int) (platform.PingResult, error) {
			pinged = true
			return platform.PingResult{}, nil
		}}
	if got := ping.Run(context.Background()); got.Status != Skip || !strings.Contains(got.Detail, "could not be proven to reach home") {
		t.Fatalf("ping: %s %q", got.Status, got.Detail)
	}
	if pinged {
		t.Fatal("pinged a subnet-routed address without proof")
	}

	d := &blackholeDialer{}
	acl := ACLBlocked{Net: n, Proof: proof, Dialer: d, Control: proof.NAS,
		Targets: []netip.AddrPort{netip.AddrPortFrom(proof.NAS.Addr(), 22)}}
	if got := acl.Run(context.Background()); got.Status != Skip {
		t.Fatalf("acl: %s %q", got.Status, got.Detail)
	}
	if len(d.dialed) != 0 {
		t.Fatalf("dialed %v without proof", d.dialed)
	}
}

func TestProbesRunWithProof(t *testing.T) {
	proof := proofFor(t, plexBody, "abc123")
	n := lanNet()
	dropped := netip.AddrPortFrom(proof.NAS.Addr(), 22)

	acl := ACLBlocked{Net: n, Proof: proof, Control: proof.NAS, Targets: []netip.AddrPort{dropped},
		Dialer: &blackholeDialer{drop: map[netip.AddrPort]bool{dropped: true}}, Timeout: 100 * time.Millisecond}
	if got := acl.Run(context.Background()); got.Status != Pass {
		t.Fatalf("acl with proof: %s %q", got.Status, got.Detail)
	}
	if got := (PlexIdentity{Net: n, Proof: proof}).Run(context.Background()); got.Status != Pass {
		t.Fatalf("plex identity: %s %q", got.Status, got.Detail)
	}
}

// okProof returns a proof that verifies against a loopback Plex server.
func okProof(t *testing.T) *NASProof {
	t.Helper()
	return proofFor(t, plexBody, "abc123")
}

// The identity is read from the MediaContainer tag only. Text that merely
// mentions the attribute, or the XML declaration's own version, is not it.
func TestParsePlexIdentity(t *testing.T) {
	id, ok := parsePlexIdentity([]byte(plexBody))
	if !ok || id.MachineIdentifier != "abc123" || id.Version != "1.41.0.1234" {
		t.Fatalf("plex body: %+v %v", id, ok)
	}
	// Attribute order and spacing do not matter; the declaration's version does not leak in.
	id, ok = parsePlexIdentity([]byte("<?xml version=\"1.0\"?>\n<MediaContainer machineIdentifier=\"abc123\" size=\"0\"/>"))
	if !ok || id.MachineIdentifier != "abc123" || id.Version != "" {
		t.Fatalf("reordered: %+v %v", id, ok)
	}
	for name, body := range map[string]string{
		"a login page":                "<html>portal</html>",
		"empty":                       "",
		"the attribute outside a tag": `machineIdentifier="abc123"`,
		"another element":             `<Media machineIdentifier="abc123">`,
		"a longer element name":       `<MediaContainerX machineIdentifier="abc123">`,
		"a longer attribute name":     `<MediaContainer xmachineIdentifier="abc123">`,
		"no identifier":               `<MediaContainer size="0" version="1.41.0.1234">`,
		"an empty identifier":         `<MediaContainer machineIdentifier="" version="1">`,
		"an unclosed tag":             `<MediaContainer machineIdentifier="abc123"`,
		"an unclosed value":           `<MediaContainer machineIdentifier="abc123>`,
		"the attribute after the tag": `<MediaContainer size="0"> machineIdentifier="abc123"`,
	} {
		if id, ok := parsePlexIdentity([]byte(body)); ok {
			t.Errorf("%s: accepted as %+v", name, id)
		}
	}
}
