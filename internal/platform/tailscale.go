package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// TailscaleSocket is where tailscaled listens for its LocalAPI on OpenWrt
// and most Linux installs.
const TailscaleSocket = "/var/run/tailscale/tailscaled.sock"

// TailscaleStatus is the part of tailscaled's LocalAPI status that transmog
// uses: whether the node is up, its own names and addresses, and the exit
// node it currently routes through.
type TailscaleStatus struct {
	BackendState string // "Running" when connected
	DNSName      string // MagicDNS name without the trailing dot, e.g. beryl.tail1234.ts.net
	HostName     string
	Addrs        []netip.Addr
	// ExitNode holds the exit node's tailnet addresses; empty when no exit
	// node is in use.
	ExitNode       []netip.Addr
	ExitNodeOnline bool
	// PrimaryRoutes are subnets this node advertises that are approved and
	// currently served by it: peers route to them through this node.
	PrimaryRoutes []netip.Prefix
	// KeyExpiry is when this node's key expires; zero when it never does
	// (tagged nodes, or expiry disabled in the admin console).
	KeyExpiry time.Time
}

// Running reports whether tailscaled is connected to the tailnet.
func (s TailscaleStatus) Running() bool { return s.BackendState == "Running" }

// State is the backend state in lower case for messages ("running",
// "needslogin"), or "unknown" when tailscaled did not say.
func (s TailscaleStatus) State() string {
	if s.BackendState == "" {
		return "unknown"
	}
	return strings.ToLower(s.BackendState)
}

// ReadTailscaleStatus asks tailscaled over its unix socket. It speaks HTTP
// natively; nothing is executed. An error means tailscaled is absent or
// not answering.
func ReadTailscaleStatus(ctx context.Context, socket string) (TailscaleStatus, error) {
	body, err := localAPI(ctx, socket, http.MethodGet, "/localapi/v0/status?peers=false", nil)
	if err != nil {
		return TailscaleStatus{}, err
	}
	defer body.Close()
	return ParseTailscaleStatus(io.LimitReader(body, 1<<20))
}

// TailscalePrefs is the part of tailscaled's preferences transmog reads.
type TailscalePrefs struct {
	WantRunning bool
	// AdvertiseRoutes are the subnets this node offers to the tailnet; an
	// admin (or an autoApprover) must approve each before peers use it.
	AdvertiseRoutes []netip.Prefix
}

// ReadTailscalePrefs asks tailscaled for its current preferences.
func ReadTailscalePrefs(ctx context.Context, socket string) (TailscalePrefs, error) {
	body, err := localAPI(ctx, socket, http.MethodGet, "/localapi/v0/prefs", nil)
	if err != nil {
		return TailscalePrefs{}, err
	}
	defer body.Close()
	return ParseTailscalePrefs(io.LimitReader(body, 1<<20))
}

// ParseTailscalePrefs decodes a LocalAPI prefs document.
func ParseTailscalePrefs(r io.Reader) (TailscalePrefs, error) {
	var doc struct {
		WantRunning     bool
		AdvertiseRoutes []string
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return TailscalePrefs{}, fmt.Errorf("decode tailscale prefs: %w", err)
	}
	return TailscalePrefs{WantRunning: doc.WantRunning, AdvertiseRoutes: parsePrefixes(doc.AdvertiseRoutes)}, nil
}

// SetTailscaleRunning is `tailscale up` / `tailscale down` without the CLI:
// it flips only WantRunning and keeps every other preference (exit node,
// routes). Going down makes tailscaled remove its routes and ip rules,
// exactly as it does when GL restarts it.
func SetTailscaleRunning(ctx context.Context, socket string, running bool) error {
	patch := fmt.Sprintf(`{"WantRunning":%t,"WantRunningSet":true}`, running)
	body, err := localAPI(ctx, socket, http.MethodPatch, "/localapi/v0/prefs", strings.NewReader(patch))
	if err != nil {
		return err
	}
	return body.Close()
}

// localAPI sends one request to tailscaled and returns the body of a 200.
func localAPI(ctx context.Context, socket, method, path string, body io.Reader) (io.ReadCloser, error) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			DisableKeepAlives: true,
		},
	}
	// tailscaled only accepts LocalAPI requests addressed to this host name.
	req, err := http.NewRequestWithContext(ctx, method, "http://local-tailscaled.sock"+path, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tailscaled: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("tailscaled: status %s", resp.Status)
	}
	return resp.Body, nil
}

// TailscaleState is one read of tailscaled: its own status and its peers,
// from a single LocalAPI request. A run takes one and every check that
// needs Tailscale shares it.
type TailscaleState struct {
	Status TailscaleStatus
	Peers  []TailscalePeer
	// Err is why tailscaled could not be read; nil when it answered.
	Err error
	// Absent is set when there is no tailscaled on this system at all (its
	// socket does not exist), as opposed to one that does not answer.
	Absent bool
}

// Running reports whether tailscaled answered and is connected.
func (s TailscaleState) Running() bool { return s.Err == nil && s.Status.Running() }

// ExitEndpoint is the public address Tailscale reaches the current exit
// node at over a direct path; invalid when relayed or unknown.
func (s TailscaleState) ExitEndpoint() netip.Addr {
	for _, p := range s.Peers {
		if p.ExitNode && p.Online && p.CurAddr.IsValid() {
			return p.CurAddr.Addr().Unmap()
		}
	}
	return netip.Addr{}
}

// ReadTailscale takes one snapshot of tailscaled: status and peers in one
// request.
func ReadTailscale(ctx context.Context, socket string) TailscaleState {
	if _, err := os.Stat(socket); errors.Is(err, fs.ErrNotExist) {
		return TailscaleState{Err: errors.New("tailscaled is not installed (no LocalAPI socket)"), Absent: true}
	}
	body, err := localAPI(ctx, socket, http.MethodGet, "/localapi/v0/status", nil)
	if err != nil {
		return TailscaleState{Err: err}
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, 4<<20))
	if err != nil {
		return TailscaleState{Err: fmt.Errorf("tailscaled: %w", err)}
	}
	st, err := ParseTailscaleStatus(bytes.NewReader(raw))
	if err != nil {
		return TailscaleState{Err: err}
	}
	peers, err := ParseTailscalePeers(bytes.NewReader(raw))
	if err != nil {
		return TailscaleState{Err: err}
	}
	return TailscaleState{Status: st, Peers: peers}
}

// ParseTailscaleStatus decodes a LocalAPI status document. Separate from
// ReadTailscaleStatus so it can be tested against fixtures.
func ParseTailscaleStatus(r io.Reader) (TailscaleStatus, error) {
	var doc struct {
		BackendState string
		Self         *struct {
			DNSName       string
			HostName      string
			TailscaleIPs  []string
			PrimaryRoutes []string
			KeyExpiry     *time.Time
		}
		ExitNodeStatus *struct {
			Online       bool
			TailscaleIPs []string // CIDRs, e.g. "100.64.0.20/32"
		}
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return TailscaleStatus{}, fmt.Errorf("decode tailscale status: %w", err)
	}
	s := TailscaleStatus{BackendState: doc.BackendState}
	if doc.Self != nil {
		s.DNSName = strings.TrimSuffix(doc.Self.DNSName, ".")
		s.HostName = doc.Self.HostName
		s.Addrs = parseAddrs(doc.Self.TailscaleIPs)
		s.PrimaryRoutes = parsePrefixes(doc.Self.PrimaryRoutes)
		if doc.Self.KeyExpiry != nil {
			s.KeyExpiry = *doc.Self.KeyExpiry
		}
	}
	if doc.ExitNodeStatus != nil {
		s.ExitNode = parseAddrs(doc.ExitNodeStatus.TailscaleIPs)
		s.ExitNodeOnline = doc.ExitNodeStatus.Online
	}
	return s, nil
}

// parseAddrs accepts plain addresses and prefixes; anything else is dropped.
func parseAddrs(in []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Addr())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// parsePrefixes keeps the entries that parse as prefixes.
func parsePrefixes(in []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// TailscalePeer is another node in the tailnet, as this node sees it.
type TailscalePeer struct {
	HostName       string
	Addrs          []netip.Addr
	Online         bool
	ExitNodeOption bool // offers itself as an exit node
	ExitNode       bool // this node's current exit node
	// CurAddr is the peer's public endpoint on a direct path; invalid when
	// traffic to it is relayed (DERP). For the exit node it is where
	// tunneled traffic leaves for the internet.
	CurAddr netip.AddrPort
}

// ReadTailscalePeers lists the other nodes in the tailnet.
func ReadTailscalePeers(ctx context.Context, socket string) ([]TailscalePeer, error) {
	body, err := localAPI(ctx, socket, http.MethodGet, "/localapi/v0/status", nil)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ParseTailscalePeers(io.LimitReader(body, 4<<20))
}

// ParseTailscalePeers decodes the Peer map of a LocalAPI status document,
// sorted by host name.
func ParseTailscalePeers(r io.Reader) ([]TailscalePeer, error) {
	var doc struct {
		Peer map[string]struct {
			HostName       string
			TailscaleIPs   []string
			Online         bool
			ExitNodeOption bool
			ExitNode       bool
			CurAddr        string
		}
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode tailscale peers: %w", err)
	}
	var out []TailscalePeer
	for _, p := range doc.Peer {
		cur, _ := netip.ParseAddrPort(p.CurAddr)
		out = append(out, TailscalePeer{HostName: p.HostName, Addrs: parseAddrs(p.TailscaleIPs), Online: p.Online,
			ExitNodeOption: p.ExitNodeOption, ExitNode: p.ExitNode, CurAddr: cur})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HostName < out[j].HostName })
	return out, nil
}
