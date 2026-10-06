package checks

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
)

// NASProof establishes, once per run, that the NAS address really belongs to
// our NAS, by fetching Plex's /identity and comparing machineIdentifier.
//
// Routing tells us where packets go next, not where they end up: a router that
// is not on the tailnet forwards 100.x addresses out to the hotel or carrier,
// and a subnet route (192.168.50.x) can collide with a hotel LAN. A matching
// machine identifier proves the path really reaches home, so every other
// probe (ping, ACL dials) waits for it. The proof itself is the minimum
// possible: one GET to the NAS's Plex port, after the routing guard passed.
// plex-identity reports the same fetch.
type NASProof struct {
	Client    *http.Client
	NAS       netip.AddrPort // zero when nas.host is not configured
	MachineID string         // "" when not pinned

	once sync.Once
	id   plexIdentity
	err  error
}

// plexIdentity is the body of GET /identity.
type plexIdentity struct {
	XMLName           xml.Name `xml:"MediaContainer"`
	MachineIdentifier string   `xml:"machineIdentifier,attr"`
	Version           string   `xml:"version,attr"`
}

// errNotPlex means the port answered with something that is not Plex.
var errNotPlex = errors.New("the response is not a Plex identity")

// Identity fetches /identity once; later callers get the same answer. The
// caller must already have passed guardOwnGear for the NAS address.
func (p *NASProof) Identity(ctx context.Context) (plexIdentity, error) {
	p.once.Do(func() {
		body, err := getSmall(ctx, p.Client, fmt.Sprintf("http://%s/identity", p.NAS))
		if err != nil {
			p.err = fmt.Errorf("Plex did not answer: %w", err)
			return
		}
		if err := xml.Unmarshal(body, &p.id); err != nil || p.id.MachineIdentifier == "" {
			p.err = errNotPlex
		}
	})
	return p.id, p.err
}

// Verify succeeds only if the NAS answered with the pinned machine
// identifier. Without a pinned identifier nothing can be proven.
func (p *NASProof) Verify(ctx context.Context) error {
	if p.MachineID == "" {
		return errors.New("plex_machine_id not set; transmog proves it reached home before probing")
	}
	id, err := p.Identity(ctx)
	if err != nil {
		return err
	}
	if id.MachineIdentifier != p.MachineID {
		return fmt.Errorf("a different Plex server (%s) answered at %s", id.MachineIdentifier, p.NAS.Addr())
	}
	return nil
}

// Prover proves, once per run, that the path reaches home. NASProof does it
// with Plex's machine identifier; ServiceProof with a user's own service
// and a pinned piece of text, for setups without Plex.
type Prover interface {
	Verify(ctx context.Context) error
}

// admit decides whether dst may be probed: the routing guard first, then
// proof that the path reaches home (see NASProof).
func admit(ctx context.Context, n Network, proof Prover, dst netip.Addr) probeGate {
	gate := n.guardOwnGear(dst)
	if !gate.allowed {
		return gate
	}
	if err := proof.Verify(ctx); err != nil {
		return probeGate{reason: fmt.Sprintf(
			"the path to %s could not be proven to reach home (%v); refusing to probe", dst, err)}
	}
	return gate
}

// PlexMachineID fetches the machine identifier Plex reports at nas, for
// `transmog setup`. It sends the same single /identity request as the proof.
func PlexMachineID(ctx context.Context, client *http.Client, nas netip.AddrPort) (string, error) {
	p := &NASProof{Client: client, NAS: nas}
	id, err := p.Identity(ctx)
	return id.MachineIdentifier, err
}
