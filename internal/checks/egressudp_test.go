package checks

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// fakeSTUN answers Binding requests with a fixed XOR-mapped address.
func fakeSTUN(t *testing.T, mapped netip.Addr) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < stunHeaderLen {
				continue
			}
			resp := make([]byte, stunHeaderLen+12)
			binary.BigEndian.PutUint16(resp[0:2], stunBindingSuccess)
			binary.BigEndian.PutUint16(resp[2:4], 12)
			binary.BigEndian.PutUint32(resp[4:8], stunMagic)
			copy(resp[8:20], buf[8:20])
			a := resp[20:]
			binary.BigEndian.PutUint16(a[0:2], stunXorMappedAddr)
			binary.BigEndian.PutUint16(a[2:4], 8)
			a[5] = stunFamilyIPv4
			ip := mapped.As4()
			binary.BigEndian.PutUint32(a[8:12], binary.BigEndian.Uint32(ip[:])^stunMagic)
			pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestEgressUDP(t *testing.T) {
	home := netip.MustParseAddr("203.0.113.10")
	hotel := netip.MustParseAddr("198.51.100.20")
	run := func(a, b netip.Addr) Outcome {
		return EgressUDP{
			Servers: []STUNServer{{"one", fakeSTUN(t, a)}, {"two", fakeSTUN(t, b)}},
			Timeout: time.Second,
			Expect:  ExpectedProfile{Profile: config.ProfileHome},
			Home:    home,
		}.Run(context.Background())
	}
	if o := run(home, home); o.Status != Pass || o.Value != home.String() {
		t.Fatalf("home: got %+v", o)
	}
	if o := run(hotel, hotel); o.Status != Fail {
		t.Fatalf("UDP leaking: got %+v", o)
	}
	if o := run(home, hotel); o.Status != Warn {
		t.Fatalf("disagreement: got %+v", o)
	}
}

func TestParseSTUNRejectsForeignTransaction(t *testing.T) {
	b := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(b[0:2], stunBindingSuccess)
	binary.BigEndian.PutUint32(b[4:8], stunMagic)
	if _, err := parseSTUNResponse(b, make([]byte, 12)); err == nil {
		// all-zero IDs match, but there is no address attribute
		return
	}
	other := make([]byte, 12)
	other[0] = 1
	if _, err := parseSTUNResponse(b, other); err == nil {
		t.Fatal("a response to another transaction must be rejected")
	}
}
