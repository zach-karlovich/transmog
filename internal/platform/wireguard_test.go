package platform

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func nlU16(v uint16) []byte {
	b := make([]byte, 2)
	binary.NativeEndian.PutUint16(b, v)
	return b
}

func nlU64(v uint64) []byte {
	b := make([]byte, 8)
	binary.NativeEndian.PutUint64(b, v)
	return b
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// sockaddrIn is a struct sockaddr_in: family in host order, port in
// network order.
func sockaddrIn(a [4]byte, port uint16) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint16(b[0:2], afInet)
	binary.BigEndian.PutUint16(b[2:4], port)
	copy(b[4:8], a[:])
	return b
}

func allowedIP(addr []byte, cidr uint8) []byte {
	family := uint16(afInet)
	if len(addr) == 16 {
		family = afInet6
	}
	return nlAttr(0, cat(nlAttr(1, nlU16(family)), nlAttr(wgAllowedIPAddr, addr), nlAttr(wgAllowedIPCIDR, []byte{cidr})))
}

var (
	testPeerKey = make([]byte, 32) // all zeros: a stand-in, never a real key
	testSecret  = []byte("a private key the parser must never keep")
)

func TestParseWGDevice(t *testing.T) {
	shake := make([]byte, 16)
	binary.NativeEndian.PutUint64(shake[0:8], 1800000000)
	peer := cat(
		nlAttr(wgPeerPublicKey, testPeerKey),
		nlAttr(2, testSecret), // WGPEER_A_PRESHARED_KEY
		nlAttr(wgPeerEndpoint, sockaddrIn([4]byte{203, 0, 113, 10}, 51820)),
		nlAttr(wgPeerKeepalive, nlU16(25)),
		nlAttr(wgPeerLastShake, shake),
		nlAttr(wgPeerRxBytes, nlU64(4096)),
		nlAttr(wgPeerTxBytes, nlU64(1234)),
		nlAttr(wgPeerAllowedIPs, allowedIP([]byte{0, 0, 0, 0}, 0)),
	)
	first := cat([]byte{wgCmdGetDevice, wgGenlVersion, 0, 0},
		nlAttr(wgDeviceIfname, []byte("wgclient1\x00")),
		nlAttr(3, testSecret), // WGDEVICE_A_PRIVATE_KEY
		nlAttr(wgDeviceListenPort, nlU16(41820)),
		nlAttr(wgDeviceFwmark, nlU32(0x8000)),
		nlAttr(wgDevicePeers, nlAttr(0, peer)),
	)
	// The same peer continued in a second message with one more allowed IP.
	more := cat(nlAttr(wgPeerPublicKey, testPeerKey), nlAttr(wgPeerAllowedIPs, allowedIP(make([]byte, 16), 0)))
	second := cat([]byte{wgCmdGetDevice, wgGenlVersion, 0, 0},
		nlAttr(wgDeviceIfname, []byte("wgclient1\x00")),
		nlAttr(wgDevicePeers, nlAttr(0, more)))

	d, err := parseWGDevice([][]byte{first, second})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "wgclient1" || d.ListenPort != 41820 || d.FwMark != 0x8000 || len(d.Peers) != 1 {
		t.Fatalf("device: %+v", d)
	}
	p := d.Peers[0]
	if p.Endpoint != netip.MustParseAddrPort("203.0.113.10:51820") || p.Keepalive != 25*time.Second ||
		!p.LastHandshake.Equal(time.Unix(1800000000, 0)) || p.RxBytes != 4096 || p.TxBytes != 1234 {
		t.Errorf("peer: %+v", p)
	}
	if len(p.AllowedIPs) != 2 || !p.AllV4() || !p.AllV6() {
		t.Errorf("allowed IPs (joined across messages): %v", p.AllowedIPs)
	}
	if full, ok := d.FullTunnel(); !ok || full.Endpoint != p.Endpoint {
		t.Errorf("full tunnel peer: %+v %v", full, ok)
	}

	if _, err := parseWGDevice([][]byte{{0, 1}}); err == nil {
		t.Error("a short message must fail")
	}
	if _, err := parseWGDevice([][]byte{{0, 1, 0, 0}}); err == nil {
		t.Error("an answer that names no interface must fail")
	}
}

func TestWGPeerCoverage(t *testing.T) {
	pfx := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	cases := []struct {
		name   string
		ips    []netip.Prefix
		v4, v6 bool
	}{
		{"default routes", pfx("0.0.0.0/0", "::/0"), true, true},
		{"the two halves", pfx("0.0.0.0/1", "128.0.0.0/1"), true, false},
		{"one half is not all", pfx("0.0.0.0/1"), false, false},
		{"a home subnet", pfx("192.168.50.0/24"), false, false},
		{"none", nil, false, false},
	}
	for _, c := range cases {
		p := WGPeer{AllowedIPs: c.ips}
		if p.AllV4() != c.v4 || p.AllV6() != c.v6 {
			t.Errorf("%s: v4 %v v6 %v", c.name, p.AllV4(), p.AllV6())
		}
	}
	if _, ok := (WGDevice{Peers: []WGPeer{{AllowedIPs: pfx("192.168.50.0/24")}}}).FullTunnel(); ok {
		t.Error("a peer for one subnet is not a full tunnel")
	}
}

// A handshake time of zero is "never", and the 8-byte form of the
// out-of-tree module on an old 32-bit kernel is read too.
func TestWGTimespec(t *testing.T) {
	if !timespec(make([]byte, 16)).IsZero() {
		t.Error("zero is never")
	}
	short := make([]byte, 8)
	binary.NativeEndian.PutUint32(short[0:4], 1800000000)
	if got := timespec(short); !got.Equal(time.Unix(1800000000, 0)) {
		t.Errorf("8-byte timespec: %v", got)
	}
	if !timespec(nil).IsZero() {
		t.Error("missing is never")
	}
}

func TestWGSockaddr(t *testing.T) {
	v6 := make([]byte, 28)
	binary.NativeEndian.PutUint16(v6[0:2], afInet6)
	binary.BigEndian.PutUint16(v6[2:4], 51820)
	copy(v6[8:24], netip.MustParseAddr("2001:db8::10").AsSlice())
	if got := sockaddr(v6); got != netip.MustParseAddrPort("[2001:db8::10]:51820") {
		t.Errorf("v6: %v", got)
	}
	if got := sockaddr(nil); got.IsValid() {
		t.Errorf("none: %v", got)
	}
}

func TestParseWireGuardLinks(t *testing.T) {
	link := func(name, kind string) []byte {
		m := make([]byte, ifinfomsgLen)
		m = append(m, nlAttr(iflaIfname, []byte(name+"\x00"))...)
		if kind != "" {
			m = append(m, nlAttr(iflaLinkinfo, nlAttr(iflaInfoKind, []byte(kind+"\x00")))...)
		}
		return nlMsg(rtmNewLink, m)
	}
	dump := cat(link("lo", ""), link("br-lan", "bridge"), link("wgclient1", "wireguard"), link("home", "wireguard"), nlMsg(nlmsgDone, nil))
	got, err := parseWireGuardLinks(dump)
	if err != nil || len(got) != 2 || got[0] != "wgclient1" || got[1] != "home" {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestGenlMessages(t *testing.T) {
	req := genlRequest(genlIDCtrl, 1, ctrlCmdGetFam, 1, stringAttr(ctrlAttrFamName, wgFamilyName))
	if int(binary.NativeEndian.Uint32(req[0:4])) != len(req) || len(req)%4 != 0 {
		t.Errorf("request length field %d, actual %d", binary.NativeEndian.Uint32(req[0:4]), len(req))
	}
	if got := cString(attrs(req[nlmsgHeaderLen+genlHeaderLen:])[ctrlAttrFamName]); got != wgFamilyName {
		t.Errorf("family name attribute: %q", got)
	}

	reply := cat([]byte{1, 2, 0, 0}, nlAttr(ctrlAttrFamName, []byte("wireguard\x00")), nlAttr(ctrlAttrFamID, nlU16(0x1c)))
	if id, err := parseGenlFamily(reply); err != nil || id != 0x1c {
		t.Errorf("family id: %#x, %v", id, err)
	}
	if _, err := parseGenlFamily([]byte{1, 2, 0, 0}); err == nil {
		t.Error("an answer without an id must fail")
	}

	// A dump: two family messages, then done.
	buf := cat(nlMsg(0x1c, []byte{0, 1, 0, 0}), nlMsg(0x1c, []byte{0, 1, 0, 0}), nlMsg(nlmsgDone, nil))
	payloads, done, errno, err := splitGenl(buf, 0x1c)
	if err != nil || !done || errno != 0 || len(payloads) != 2 {
		t.Errorf("dump: %d payloads, done %v, errno %d, %v", len(payloads), done, errno, err)
	}
	// The kernel's refusal carries a negative errno.
	neg := make([]byte, 4)
	binary.NativeEndian.PutUint32(neg, uint32(0xffffffff)) // -1, EPERM
	if _, done, errno, _ := splitGenl(nlMsg(nlmsgError, neg), 0x1c); !done || errno != 1 {
		t.Errorf("error: done %v, errno %d", done, errno)
	}
	if _, _, _, err := splitGenl([]byte{200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 0x1c); err == nil {
		t.Error("a length past the buffer must fail")
	}
	// A dump the kernel marks as interrupted may be inconsistent: refused.
	intr := nlMsg(0x1c, []byte{0, 1, 0, 0})
	binary.NativeEndian.PutUint16(intr[6:8], nlmDumpIntr)
	if _, _, _, err := splitGenl(cat(nlMsg(0x1c, []byte{0, 1, 0, 0}), intr), 0x1c); err == nil {
		t.Error("an interrupted dump must fail")
	}
	// The buffers that held the kernel's answer (keys included) are zeroed.
	a, b := []byte{1, 2, 3}, []byte{4}
	wipe(a, b)
	if a[0]|a[1]|a[2]|b[0] != 0 {
		t.Errorf("wipe left %v %v", a, b)
	}
}
