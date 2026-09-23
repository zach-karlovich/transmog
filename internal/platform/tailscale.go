package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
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
}

// Running reports whether tailscaled is connected to the tailnet.
func (s TailscaleStatus) Running() bool { return s.BackendState == "Running" }

// ReadTailscaleStatus asks tailscaled over its unix socket. It speaks HTTP
// natively; nothing is executed. An error means tailscaled is absent or
// not answering.
func ReadTailscaleStatus(ctx context.Context, socket string) (TailscaleStatus, error) {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			DisableKeepAlives: true,
		},
	}
	// tailscaled only accepts LocalAPI requests addressed to this host name.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status?peers=false", nil)
	if err != nil {
		return TailscaleStatus{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return TailscaleStatus{}, fmt.Errorf("tailscaled: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return TailscaleStatus{}, fmt.Errorf("tailscaled: status %s", resp.Status)
	}
	return ParseTailscaleStatus(io.LimitReader(resp.Body, 1<<20))
}

// ParseTailscaleStatus decodes a LocalAPI status document. Separate from
// ReadTailscaleStatus so it can be tested against fixtures.
func ParseTailscaleStatus(r io.Reader) (TailscaleStatus, error) {
	var doc struct {
		BackendState string
		Self         *struct {
			DNSName      string
			HostName     string
			TailscaleIPs []string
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
