package platform

// Listening sockets from /proc/net/{tcp,tcp6,udp,udp6}. No build tag: the
// parser is tested everywhere; the files exist only on Linux.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Listener is a socket that accepts traffic: a listening TCP socket or an
// unconnected UDP socket.
type Listener struct {
	Proto string // "tcp" or "udp"
	Addr  netip.Addr
	Port  uint16
}

func (l Listener) String() string {
	return fmt.Sprintf("%s/%d on %s", l.Proto, l.Port, l.Addr)
}

// Wildcard reports whether the socket is bound to every address.
func (l Listener) Wildcard() bool { return l.Addr.IsUnspecified() }

const tcpListen = "0A"

// ReadListeners lists every listening socket, sorted by protocol and port.
func ReadListeners() ([]Listener, error) {
	var out []Listener
	for _, f := range []struct{ path, proto string }{
		{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp"}, {"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp"},
	} {
		fh, err := os.Open(f.path)
		if err != nil {
			if f.path == "/proc/net/tcp" {
				return nil, fmt.Errorf("read sockets: %w", err)
			}
			continue // no IPv6
		}
		ls, err := parseProcSockets(fh, f.proto)
		fh.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, ls...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}

// parseProcSockets reads one table. Columns: sl local_address rem_address
// st ...; addresses are hex words in host byte order, then ":" and the port.
func parseProcSockets(r io.Reader, proto string) ([]Listener, error) {
	var out []Listener
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		local, remote, state := f[1], f[2], f[3]
		switch proto {
		case "tcp":
			if state != tcpListen {
				continue
			}
		case "udp":
			if _, port, _ := strings.Cut(remote, ":"); port != "0000" {
				continue // connected: a client socket, not a listener
			}
		}
		hexAddr, hexPort, ok := strings.Cut(local, ":")
		if !ok {
			continue
		}
		addr, err := procHexAddr(hexAddr)
		if err != nil {
			continue
		}
		port, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil {
			continue
		}
		out = append(out, Listener{Proto: proto, Addr: addr, Port: uint16(port)})
	}
	return out, sc.Err()
}

// procHexAddr decodes an IPv4 (8 hex digits) or IPv6 (32) address as
// printed by the kernel: each 32-bit word in host byte order.
func procHexAddr(s string) (netip.Addr, error) {
	raw, err := hex.DecodeString(s)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, fmt.Errorf("bad address %q", s)
	}
	// The text is the word's numeric value; writing that value back in host
	// order restores the address bytes as they were in memory.
	b := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:i+4]))
	}
	a, _ := netip.AddrFromSlice(b)
	return a.Unmap(), nil
}
