package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// PingMethod says how reachability was measured, so results are honest about
// what was actually tested.
type PingMethod string

const (
	// PingICMPUnprivileged uses a datagram ICMP socket (no root needed on
	// macOS; on Linux only if net.ipv4.ping_group_range allows it).
	PingICMPUnprivileged PingMethod = "icmp-unprivileged"
	// PingICMPPrivileged uses a raw ICMP socket (root, e.g. on the router).
	PingICMPPrivileged PingMethod = "icmp-privileged"
	// PingTCP times a TCP handshake when no ICMP socket can be opened.
	PingTCP PingMethod = "tcp-connect"
)

// PingResult is one successful round trip.
type PingResult struct {
	Method PingMethod
	RTT    time.Duration
}

// pingTimeout caps one echo, whatever the caller's deadline.
const pingTimeout = 2 * time.Second

// Ping sends one echo request to dst and waits for the reply.
//
// The method is chosen by capability, not by outcome: if an ICMP socket can
// be opened, ICMP is the answer even when the echo times out (a filtered
// ICMP is itself a finding). Only when no ICMP socket is available does it
// fall back to timing a TCP handshake to tcpPort. The returned method is set
// even when err is non-nil.
func Ping(ctx context.Context, dst netip.Addr, tcpPort int) (PingResult, error) {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()

	for _, method := range []PingMethod{PingICMPUnprivileged, PingICMPPrivileged} {
		conn, err := listenICMP(method, dst.Is4())
		if err != nil {
			continue // no permission for this socket type; try the next
		}
		defer conn.Close()
		rtt, err := echo(ctx, conn, method, dst)
		return PingResult{Method: method, RTT: rtt}, err
	}

	rtt, err := tcpPing(ctx, dst, tcpPort)
	return PingResult{Method: PingTCP, RTT: rtt}, err
}

func listenICMP(method PingMethod, v4 bool) (*icmp.PacketConn, error) {
	switch {
	case method == PingICMPUnprivileged && v4:
		return icmp.ListenPacket("udp4", "0.0.0.0")
	case method == PingICMPUnprivileged:
		return icmp.ListenPacket("udp6", "::")
	case v4:
		return icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	default:
		return icmp.ListenPacket("ip6:ipv6-icmp", "::")
	}
}

// echo sends one echo request and waits for the matching reply. Replies are
// matched on sequence number and peer only, because Linux rewrites the echo
// ID on unprivileged sockets.
func echo(ctx context.Context, conn *icmp.PacketConn, method PingMethod, dst netip.Addr) (time.Duration, error) {
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}

	var reqType, replyType icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	proto := 1 // IANA protocol number for ICMP
	if dst.Is6() {
		reqType, replyType, proto = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, 58
	}

	seq := int(time.Now().UnixNano() & 0xffff)
	req := icmp.Message{Type: reqType, Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: seq, Data: []byte("transmog")}}
	wire, err := req.Marshal(nil)
	if err != nil {
		return 0, err
	}

	var peer net.Addr = &net.IPAddr{IP: dst.AsSlice()}
	if method == PingICMPUnprivileged {
		peer = &net.UDPAddr{IP: dst.AsSlice()}
	}

	start := time.Now()
	if _, err := conn.WriteTo(wire, peer); err != nil {
		return 0, fmt.Errorf("send echo: %w", err)
	}

	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, fmt.Errorf("no echo reply: %w", err)
		}
		if addrOf(from) != dst {
			continue
		}
		msg, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil || msg.Type != replyType {
			continue
		}
		if e, ok := msg.Body.(*icmp.Echo); ok && e.Seq == seq {
			return time.Since(start), nil
		}
	}
}

// tcpPing times a TCP handshake. A refused connection still proves the host
// answered, so it counts as a round trip.
func tcpPing(ctx context.Context, dst netip.Addr, port int) (time.Duration, error) {
	var d net.Dialer
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(dst, uint16(port)).String())
	rtt := time.Since(start)
	if err == nil {
		conn.Close()
		return rtt, nil
	}
	if IsConnRefused(err) {
		return rtt, nil
	}
	return 0, fmt.Errorf("tcp connect to port %d: %w", port, err)
}

func addrOf(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.AddrPort().Addr().Unmap()
	case *net.IPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// IsConnRefused reports whether err means the peer answered a TCP SYN with a
// RST (connection refused), as opposed to a timeout or an unreachable route.
func IsConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
