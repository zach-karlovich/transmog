package checks

// egress-udp: does UDP leave from the same place as TCP?
//
// The IPv4 egress check measures HTTPS over TCP. QUIC (HTTP/3), WebRTC and
// games use UDP, and a setup that tunnels TCP but not UDP leaks exactly
// those. STUN servers answer a tiny UDP request with the public address and
// port they saw it come from (RFC 5389). Two operators must agree, and the
// answer is judged like egress-ipv4.
//
// A pass proves: at least two STUN operators saw the same public address
// over UDP, and it matches the expected profile.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// STUNServer is one operator's STUN endpoint (host:port).
type STUNServer struct {
	Operator string
	Addr     string
}

// DefaultSTUNServers are run by distinct operators; two must agree, so one
// being down or blocked does not leave UDP egress undetermined.
var DefaultSTUNServers = []STUNServer{
	{Operator: "google", Addr: "stun.l.google.com:19302"},
	{Operator: "cloudflare", Addr: "stun.cloudflare.com:3478"},
	{Operator: "twilio", Addr: "global.stun.twilio.com:3478"},
}

// EgressUDP asks STUN servers which address UDP traffic comes from.
type EgressUDP struct {
	Servers []STUNServer
	Timeout time.Duration
	Expect  ExpectedProfile
	Home    netip.Addr
	// ExitEndpoint: as EgressV4.ExitEndpoint.
	ExitEndpoint func(context.Context) netip.Addr
	// Control, when set, is applied to each probe socket: the wiring uses
	// it to bind them to a WireGuard interface. Name lookups are not bound.
	Control func(network, address string, c syscall.RawConn) error
}

func (EgressUDP) Info() Info {
	return Info{ID: "egress-udp", Category: "egress", Scope: ScopeBoth, Needs: NeedsInternet}
}

func (c EgressUDP) Run(ctx context.Context) Outcome {
	obs := stunRound(ctx, c.Servers, c.Timeout, c.Control)
	cons := agree(obs)
	out := homeChanged(judgeEgressV4(cons, c.Expect.Profile, c.Home), cons, c.Home, endpoint(ctx, c.ExitEndpoint), c.Expect.ViaWireGuard())
	if out.Status == Pass && c.Expect.Profile == config.ProfileHome {
		out.Detail = "UDP exits through home too"
	}
	out = otherVPN(viaWireGuard(out, c.Expect, "UDP", " too"), c.Expect)
	out.Detail = joinDetail(out.Detail, "STUN: "+describeObservations(obs))
	return out
}

// stunRound asks every server once, at the same time, which address the
// request came from.
func stunRound(ctx context.Context, servers []STUNServer, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) []Observation {
	obs := make([]Observation, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			host, _, _ := net.SplitHostPort(s.Addr)
			o := Observation{Operator: s.Operator, Host: host}
			addr, local, err := stunBinding(ctx, s.Addr, timeout, control)
			o.Local = local
			switch {
			case err != nil:
				o.Err = err
			case !config.IsPublic(addr):
				o.Err = fmt.Errorf("answered with a non-public address (%s)", addr)
			default:
				o.Addr = addr
			}
			obs[i] = o
		}()
	}
	wg.Wait()
	return obs
}

const (
	stunMagic           = 0x2112A442
	stunBindingRequest  = 0x0001
	stunBindingSuccess  = 0x0101
	stunMappedAddress   = 0x0001
	stunXorMappedAddr   = 0x0020
	stunHeaderLen       = 20
	stunFamilyIPv4      = 0x01
	stunMaxResponseSize = 1500
)

// stunBinding sends one Binding request over IPv4 UDP and returns the
// mapped address from the response, with the local address the request
// left from. control, when set, is applied to the probe socket (not to the
// name lookup).
func stunBinding(ctx context.Context, server string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) (mapped, local netip.Addr, err error) {
	d := net.Dialer{Timeout: timeout, Control: control}
	conn, err := d.DialContext(ctx, "udp4", server)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	defer conn.Close()
	local = localOf(conn.LocalAddr())
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	req := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(req[0:2], stunBindingRequest)
	binary.BigEndian.PutUint32(req[4:8], stunMagic)
	if _, err := rand.Read(req[8:20]); err != nil {
		return netip.Addr{}, local, err
	}
	// UDP can drop the request; try twice within the deadline.
	buf := make([]byte, stunMaxResponseSize)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := conn.Write(req); err != nil {
			return netip.Addr{}, local, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout / 2))
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		mapped, err = parseSTUNResponse(buf[:n], req[8:20])
		return mapped, local, err
	}
	return netip.Addr{}, local, errors.New("no STUN answer")
}

// parseSTUNResponse extracts the (XOR-)mapped IPv4 address.
func parseSTUNResponse(b, txID []byte) (netip.Addr, error) {
	if len(b) < stunHeaderLen || binary.BigEndian.Uint16(b[0:2]) != stunBindingSuccess ||
		binary.BigEndian.Uint32(b[4:8]) != stunMagic || string(b[8:20]) != string(txID) {
		return netip.Addr{}, errors.New("not a STUN binding success for our request")
	}
	attrs := b[stunHeaderLen:]
	if l := int(binary.BigEndian.Uint16(b[2:4])); l <= len(attrs) {
		attrs = attrs[:l]
	}
	var mapped netip.Addr
	for len(attrs) >= 4 {
		typ := binary.BigEndian.Uint16(attrs[0:2])
		l := int(binary.BigEndian.Uint16(attrs[2:4]))
		if 4+l > len(attrs) {
			break
		}
		v := attrs[4 : 4+l]
		if len(v) >= 8 && v[1] == stunFamilyIPv4 {
			var ip [4]byte
			copy(ip[:], v[4:8])
			switch typ {
			case stunXorMappedAddr:
				binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(ip[:])^stunMagic)
				return netip.AddrFrom4(ip), nil
			case stunMappedAddress:
				mapped = netip.AddrFrom4(ip)
			}
		}
		attrs = attrs[4+(l+3)&^3:]
	}
	if mapped.IsValid() {
		return mapped, nil
	}
	return netip.Addr{}, errors.New("STUN answer had no IPv4 mapped address")
}
