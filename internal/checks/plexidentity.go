package checks

// plex-identity: is Plex on the NAS reachable over the tailnet, and is it
// really our server?
//
// A pass proves: GET /identity on NAS:32400 returned 200 with a Plex
// MediaContainer, and, when nas.plex_machine_id is set, the server's
// machineIdentifier matches it. Plain HTTP is fine here: the tailnet already
// encrypts the traffic end to end with WireGuard.

import (
	"context"
	"fmt"

	"github.com/zach-karlovich/transmog/internal/config"
)

// isOwnNode reports whether an address is a tailnet node's own (bound to
// its key). A variable so tests can serve Plex on loopback.
var isOwnNode = config.IsTailnet

// PlexIdentity reports the NAS identity fetched by the shared NASProof.
type PlexIdentity struct {
	Net   Network
	Proof *NASProof
}

func (PlexIdentity) Info() Info {
	return Info{ID: "plex-identity", Category: "tailnet", Scope: ScopeBoth, Needs: NeedsInternet, Impact: Health}
}

func (c PlexIdentity) Run(ctx context.Context) Outcome {
	if !c.Proof.NAS.IsValid() {
		return skipped("nas.host not configured")
	}
	gate := c.Net.guardOwnGear(c.Proof.NAS.Addr())
	if !gate.allowed {
		return skipped(gate.reason)
	}

	expected := "200"
	if c.Proof.MachineID != "" {
		expected += ", machine " + c.Proof.MachineID
	}
	// A tailnet address belongs to one node's key: whatever answers there is
	// your node, so a different Plex is a reinstall or reset (health). A
	// subnet-routed address could be another network's machine (protection).
	impact, ownNode := Protection, isOwnNode(c.Proof.NAS.Addr())
	if ownNode {
		impact = Health
	}
	id, err := c.Proof.Identity(ctx)
	switch {
	case err == errNotPlex:
		return Outcome{Status: Fail, Value: "not Plex", Expected: expected, Impact: impact,
			Detail: joinDetail("port answered but the response is not a Plex identity", gate.taint)}
	case err != nil:
		return Outcome{Status: Fail, Value: "unreachable", Expected: expected, Detail: joinDetail(err.Error(), gate.taint)}
	}
	value := "200, v" + id.Version

	switch {
	case c.Proof.MachineID == "":
		return Outcome{Status: Pass, Value: value, Expected: expected,
			Fix: &Fix{Key: "nas.plex_machine_id", Value: id.MachineIdentifier, Why: "pins your Plex server, proving the path reaches home"},
			Detail: joinDetail(
				fmt.Sprintf("Plex answered; set nas.plex_machine_id to %q to pin the server's identity", id.MachineIdentifier),
				gate.taint)}
	case id.MachineIdentifier == c.Proof.MachineID:
		return Outcome{Status: Pass, Value: value, Expected: expected,
			Detail: joinDetail("Plex answered with the expected machine identifier", gate.taint)}
	case ownNode:
		return Outcome{Status: Warn, Value: value + ", machine " + id.MachineIdentifier, Expected: expected, Impact: Health,
			Fix: &Fix{Key: "nas.plex_machine_id", Value: id.MachineIdentifier, Why: "the machine ID Plex reports now"},
			Detail: joinDetail("Plex answered at your tailnet node with a new machine ID: Plex was reinstalled or reset. "+
				"Until nas.plex_machine_id is updated in Settings, probes that need proof of home wait", gate.taint)}
	default:
		return Outcome{Status: Fail, Value: value + ", machine " + id.MachineIdentifier, Expected: expected, Impact: Protection,
			Detail: joinDetail("a different Plex server answered at this subnet-routed address: the path may not reach home", gate.taint)}
	}
}
