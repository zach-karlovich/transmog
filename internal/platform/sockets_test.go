package platform

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func TestParseProcSockets(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("fixtures are from a little-endian router")
	}
	tcp := `  sl  local_address rem_address   st tx_queue
   0: 01004064:1F98 00000000:0000 0A 00000000:00000000
   1: 00000000:0016 00000000:0000 0A 00000000:00000000
   2: 0208A8C0:C350 0A090909:01BB 01 00000000:00000000
`
	ls, err := parseProcSockets(strings.NewReader(tcp), "tcp")
	if err != nil || len(ls) != 2 {
		t.Fatalf("got %v %v", ls, err)
	}
	if ls[0].Addr != netip.MustParseAddr("100.64.0.1") || ls[0].Port != 8088 {
		t.Errorf("tailnet listener: %+v", ls[0])
	}
	if !ls[1].Wildcard() || ls[1].Port != 22 {
		t.Errorf("wildcard ssh: %+v", ls[1])
	}

	tcp6 := `  sl  local_address                         remote_address                        st
   0: 000080FE00000000FF3412AC9A7856FE:0035 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A
`
	ls, err = parseProcSockets(strings.NewReader(tcp6), "tcp")
	if err != nil || len(ls) != 2 {
		t.Fatalf("v6: got %v %v", ls, err)
	}
	if ls[0].Addr != netip.MustParseAddr("fe80::ac12:34ff:fe56:789a") || ls[0].Port != 53 {
		t.Errorf("v6 link-local dns: %+v", ls[0])
	}
	if !ls[1].Wildcard() || ls[1].Port != 443 {
		t.Errorf("v6 wildcard: %+v", ls[1])
	}

	udp := `   sl  local_address rem_address   st
   1: 00000000:A2A9 00000000:0000 07
   2: 01004064:E207 0A090909:0035 01
`
	ls, err = parseProcSockets(strings.NewReader(udp), "udp")
	if err != nil || len(ls) != 1 || ls[0].Port != 41641 || ls[0].Proto != "udp" {
		t.Fatalf("udp: got %v %v", ls, err)
	}
}
