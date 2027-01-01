package platform

// Kernel WireGuard interfaces, read natively: which links are WireGuard
// (rtnetlink) and what each one's peers are doing (generic netlink, the
// "wireguard" family of <linux/wireguard.h>, which is what `wg show`
// reads). The sockets are in wireguard_linux.go; the message parsers here
// have no build tag, so they are tested on every development platform.
//
// The kernel's answer carries the interface's private key and any
// preshared key, and there is no asking for less. The parser never reads
// those attributes, keeps a peer's public key only long enough to join a
// reply that spans several messages, and the buffers that held the answer
// are zeroed once it is parsed (wipe). No key is stored, returned or
// logged.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// ErrNoWireGuard means this system cannot be asked about WireGuard (not
// Linux).
var ErrNoWireGuard = errors.New("WireGuard state is only readable on Linux")

// WGDevice is one WireGuard interface.
type WGDevice struct {
	Name       string
	ListenPort uint16
	// FwMark is the mark the interface puts on its own encrypted packets
	// (0 when unset), which is how they find the way out past the rules
	// that send everything else into the tunnel.
	FwMark uint32
	Peers  []WGPeer
}

// WGPeer is one peer of a WireGuard interface.
type WGPeer struct {
	Endpoint netip.AddrPort // zero when none is set
	// LastHandshake is when the current session's keys were agreed; zero
	// when there has been no handshake.
	LastHandshake    time.Time
	RxBytes, TxBytes uint64
	Keepalive        time.Duration // 0 when off
	AllowedIPs       []netip.Prefix
}

// AllV4 reports whether the peer's allowed IPs cover every IPv4 address:
// 0.0.0.0/0, or the two halves some setups use to leave the default route
// alone.
func (p WGPeer) AllV4() bool { return covers(p.AllowedIPs, "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1") }

// AllV6 is AllV4 for IPv6.
func (p WGPeer) AllV6() bool { return covers(p.AllowedIPs, "::/0", "::/1", "8000::/1") }

func covers(have []netip.Prefix, all, low, high string) bool {
	var lo, hi bool
	for _, p := range have {
		switch p.String() {
		case all:
			return true
		case low:
			lo = true
		case high:
			hi = true
		}
	}
	return lo && hi
}

// FullTunnel returns the peer every IPv4 packet entering the interface is
// encrypted to, if there is one: WireGuard picks the peer by destination,
// so such a peer is where "all traffic" goes.
func (d WGDevice) FullTunnel() (WGPeer, bool) {
	for _, p := range d.Peers {
		if p.AllV4() {
			return p, true
		}
	}
	return WGPeer{}, false
}

// Message types and attributes from <linux/netlink.h>, <linux/genetlink.h>,
// <linux/if_link.h> and <linux/wireguard.h>: stable kernel ABI.
const (
	rtmNewLink      = 16
	ifinfomsgLen    = 16
	iflaIfname      = 3
	iflaLinkinfo    = 18
	iflaInfoKind    = 1
	genlHeaderLen   = 4
	genlIDCtrl      = 0x10
	ctrlCmdGetFam   = 3
	ctrlAttrFamID   = 1
	ctrlAttrFamName = 2
	wgFamilyName    = "wireguard"
	wgCmdGetDevice  = 0
	wgGenlVersion   = 1

	wgDeviceIfname     = 2
	wgDeviceListenPort = 6
	wgDeviceFwmark     = 7
	wgDevicePeers      = 8

	wgPeerPublicKey  = 1
	wgPeerEndpoint   = 4
	wgPeerKeepalive  = 5
	wgPeerLastShake  = 6
	wgPeerRxBytes    = 7
	wgPeerTxBytes    = 8
	wgPeerAllowedIPs = 9

	wgAllowedIPAddr = 2
	wgAllowedIPCIDR = 3

	afInet  = 2
	afInet6 = 10
)

// eachAttr calls fn for every attribute in order. WireGuard's lists (peers,
// allowed IPs) repeat one attribute type per element, so the map that
// attrs returns cannot hold them.
func eachAttr(b []byte, fn func(typ uint16, v []byte)) {
	for len(b) >= rtattrHeaderLen {
		n := int(binary.NativeEndian.Uint16(b[0:2]))
		typ := binary.NativeEndian.Uint16(b[2:4]) & 0x3fff // strip NLA_F_NESTED/NET_BYTEORDER
		if n < rtattrHeaderLen || n > len(b) {
			return
		}
		fn(typ, b[rtattrHeaderLen:n])
		a := align4(n)
		if a >= len(b) {
			return
		}
		b = b[a:]
	}
}

// parseWireGuardLinks returns the names of the links whose kind is
// "wireguard" in an RTM_GETLINK dump.
func parseWireGuardLinks(b []byte) ([]string, error) {
	var out []string
	err := eachMessage(b, rtmNewLink, func(m []byte) error {
		if len(m) < ifinfomsgLen {
			return fmt.Errorf("netlink: short link message")
		}
		a := attrs(m[ifinfomsgLen:])
		if cString(attrs(a[iflaLinkinfo])[iflaInfoKind]) == wgFamilyName {
			out = append(out, cString(a[iflaIfname]))
		}
		return nil
	})
	return out, err
}

// parseGenlFamily returns the family id from a CTRL_CMD_GETFAMILY reply
// (one generic netlink payload: header, then attributes).
func parseGenlFamily(m []byte) (uint16, error) {
	if len(m) < genlHeaderLen {
		return 0, fmt.Errorf("netlink: short generic netlink message")
	}
	id := attrs(m[genlHeaderLen:])[ctrlAttrFamID]
	if len(id) < 2 {
		return 0, fmt.Errorf("netlink: no family id in the answer")
	}
	return binary.NativeEndian.Uint16(id), nil
}

// parseWGDevice decodes the generic netlink payloads of one
// WG_CMD_GET_DEVICE dump. A device with many peers or allowed IPs arrives
// in several messages; a peer cut at a message boundary is continued in
// the next one under the same public key.
func parseWGDevice(msgs [][]byte) (WGDevice, error) {
	var d WGDevice
	index := map[string]int{} // public key to position in d.Peers, for this parse only
	for _, m := range msgs {
		if len(m) < genlHeaderLen {
			return WGDevice{}, fmt.Errorf("netlink: short WireGuard message")
		}
		eachAttr(m[genlHeaderLen:], func(typ uint16, v []byte) {
			switch typ {
			case wgDeviceIfname:
				d.Name = cString(v)
			case wgDeviceListenPort:
				if len(v) >= 2 {
					d.ListenPort = binary.NativeEndian.Uint16(v)
				}
			case wgDeviceFwmark:
				d.FwMark, _ = u32(v)
			case wgDevicePeers:
				eachAttr(v, func(_ uint16, peer []byte) {
					key, p := parseWGPeer(peer)
					if i, ok := index[key]; ok && key != "" {
						d.Peers[i].AllowedIPs = append(d.Peers[i].AllowedIPs, p.AllowedIPs...)
						return
					}
					index[key] = len(d.Peers)
					d.Peers = append(d.Peers, p)
				})
			}
		})
	}
	if d.Name == "" {
		return WGDevice{}, fmt.Errorf("netlink: WireGuard answer names no interface")
	}
	return d, nil
}

// parseWGPeer returns the peer and its public key, the latter only as the
// key parseWGDevice joins continued peers by.
func parseWGPeer(b []byte) (key string, p WGPeer) {
	eachAttr(b, func(typ uint16, v []byte) {
		switch typ {
		case wgPeerPublicKey:
			key = string(v)
		case wgPeerEndpoint:
			p.Endpoint = sockaddr(v)
		case wgPeerKeepalive:
			if len(v) >= 2 {
				p.Keepalive = time.Duration(binary.NativeEndian.Uint16(v)) * time.Second
			}
		case wgPeerLastShake:
			p.LastHandshake = timespec(v)
		case wgPeerRxBytes:
			if len(v) >= 8 {
				p.RxBytes = binary.NativeEndian.Uint64(v)
			}
		case wgPeerTxBytes:
			if len(v) >= 8 {
				p.TxBytes = binary.NativeEndian.Uint64(v)
			}
		case wgPeerAllowedIPs:
			eachAttr(v, func(_ uint16, ip []byte) {
				a := attrs(ip)
				addr, ok := netip.AddrFromSlice(a[wgAllowedIPAddr])
				if !ok || len(a[wgAllowedIPCIDR]) < 1 {
					return
				}
				if pfx := netip.PrefixFrom(addr, int(a[wgAllowedIPCIDR][0])); pfx.IsValid() {
					p.AllowedIPs = append(p.AllowedIPs, pfx.Masked())
				}
			})
		}
	})
	return key, p
}

// sockaddr decodes a struct sockaddr_in or sockaddr_in6: the family in
// host byte order, the port in network byte order.
func sockaddr(b []byte) netip.AddrPort {
	if len(b) < 8 {
		return netip.AddrPort{}
	}
	port := binary.BigEndian.Uint16(b[2:4])
	switch family := binary.NativeEndian.Uint16(b[0:2]); {
	case family == afInet:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port)
	case family == afInet6 && len(b) >= 24:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port)
	}
	return netip.AddrPort{}
}

// timespec decodes the last handshake time: two 64-bit fields, or two
// 32-bit ones from the out-of-tree module on an old 32-bit kernel. Zero
// seconds means no handshake yet.
func timespec(b []byte) time.Time {
	var sec, nsec int64
	switch {
	case len(b) >= 16:
		sec, nsec = int64(binary.NativeEndian.Uint64(b[0:8])), int64(binary.NativeEndian.Uint64(b[8:16]))
	case len(b) >= 8:
		sec, nsec = int64(int32(binary.NativeEndian.Uint32(b[0:4]))), int64(int32(binary.NativeEndian.Uint32(b[4:8])))
	}
	if sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// genlRequest builds one generic netlink request: the netlink header, the
// generic header, then attrs.
func genlRequest(family, flags uint16, cmd, version uint8, attrs []byte) []byte {
	b := make([]byte, nlmsgHeaderLen+genlHeaderLen, nlmsgHeaderLen+genlHeaderLen+len(attrs))
	binary.NativeEndian.PutUint32(b[0:4], uint32(cap(b)))
	binary.NativeEndian.PutUint16(b[4:6], family)
	binary.NativeEndian.PutUint16(b[6:8], flags)
	binary.NativeEndian.PutUint32(b[8:12], 1) // sequence number; one request per socket read
	b[nlmsgHeaderLen], b[nlmsgHeaderLen+1] = cmd, version
	return append(b, attrs...)
}

// stringAttr is one NUL-terminated string attribute, padded to 4 bytes.
func stringAttr(typ uint16, s string) []byte {
	n := rtattrHeaderLen + len(s) + 1
	b := make([]byte, align4(n))
	binary.NativeEndian.PutUint16(b[0:2], uint16(n))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	copy(b[rtattrHeaderLen:], s)
	return b
}

// wipe zeroes buffers that held the kernel's answer, keys included.
func wipe(bufs ...[]byte) {
	for _, b := range bufs {
		clear(b)
	}
}

// nlmDumpIntr is NLM_F_DUMP_INTR: the dump was interrupted by a change and
// may be inconsistent.
const nlmDumpIntr = 0x10

// splitGenl returns the payloads of the messages of type family in one
// receive buffer, whether the answer is finished, and the kernel's error
// if it sent one (errno is positive; 0 is a plain acknowledgment).
func splitGenl(b []byte, family uint16) (payloads [][]byte, done bool, errno int, err error) {
	for len(b) >= nlmsgHeaderLen {
		n := int(binary.NativeEndian.Uint32(b[0:4]))
		if n < nlmsgHeaderLen || n > len(b) {
			wipe(payloads...)
			return nil, true, 0, fmt.Errorf("netlink: bad message length %d", n)
		}
		if binary.NativeEndian.Uint16(b[6:8])&nlmDumpIntr != 0 {
			wipe(payloads...)
			return nil, true, 0, errors.New("netlink: the answer was interrupted by a change")
		}
		switch typ := binary.NativeEndian.Uint16(b[4:6]); typ {
		case nlmsgDone:
			return payloads, true, 0, nil
		case nlmsgError:
			if n >= nlmsgHeaderLen+4 {
				errno = -int(int32(binary.NativeEndian.Uint32(b[nlmsgHeaderLen : nlmsgHeaderLen+4])))
			}
			return payloads, true, errno, nil
		case family:
			payloads = append(payloads, append([]byte(nil), b[nlmsgHeaderLen:n]...))
		}
		b = nextMessage(b, n)
	}
	return payloads, false, 0, nil
}
