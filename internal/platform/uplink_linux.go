//go:build linux

package platform

import (
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	procWireless = "/proc/net/wireless"
	siocgiwessid = 0x8B1B // SIOCGIWESSID from <linux/wireless.h>
	siocgiwfreq  = 0x8B05 // SIOCGIWFREQ
	iwEssidMax   = 32
)

// iwreq mirrors struct iwreq: the interface name, then a 16-byte union that
// holds an iw_point (pointer, length, flags) or an iw_freq (m, e, i, flags).
type iwreq struct {
	name [16]byte
	data [16]byte
}

// ReadUplink describes the default route's interface. Wi-Fi details come
// from wireless extensions (one ioctl each, the same calls iwinfo makes)
// and /proc/net/wireless. Every part is best effort: a field that cannot be
// read stays empty rather than failing the whole answer.
func ReadUplink() (Uplink, error) {
	gw, err := DefaultGateway()
	if err != nil {
		return Uplink{}, err
	}
	u := Uplink{Interface: gw.Interface, Gateway: gw.IP, Kind: "ethernet"}
	if _, err := os.Stat("/sys/class/net/" + gw.Interface + "/wireless"); err != nil {
		return u, nil
	}
	u.Kind = "wifi"
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return u, nil
	}
	defer syscall.Close(fd)
	u.SSID = iwESSID(fd, gw.Interface)
	u.FreqMHz = iwFreq(fd, gw.Interface)
	if f, err := os.Open(procWireless); err == nil {
		u.SignalDBm, _ = parseProcWireless(f, gw.Interface)
		f.Close()
	}
	return u, nil
}

func newIwreq(iface string) iwreq {
	var req iwreq
	copy(req.name[:len(req.name)-1], iface)
	return req
}

func ioctl(fd int, op uintptr, req *iwreq) bool {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), op, uintptr(unsafe.Pointer(req)))
	return errno == 0
}

func iwESSID(fd int, iface string) string {
	buf := make([]byte, iwEssidMax+1)
	req := newIwreq(iface)
	*(*uintptr)(unsafe.Pointer(&req.data[0])) = uintptr(unsafe.Pointer(&buf[0]))
	*(*uint16)(unsafe.Pointer(&req.data[unsafe.Sizeof(uintptr(0))])) = uint16(len(buf))
	ok := ioctl(fd, siocgiwessid, &req)
	runtime.KeepAlive(buf)
	if !ok {
		return ""
	}
	n := int(*(*uint16)(unsafe.Pointer(&req.data[unsafe.Sizeof(uintptr(0))])))
	if n > iwEssidMax {
		n = iwEssidMax
	}
	return strings.TrimRight(string(buf[:n]), "\x00")
}

func iwFreq(fd int, iface string) int {
	req := newIwreq(iface)
	if !ioctl(fd, siocgiwfreq, &req) {
		return 0
	}
	m := *(*int32)(unsafe.Pointer(&req.data[0]))
	e := *(*int16)(unsafe.Pointer(&req.data[4]))
	return iwFreqMHz(m, e)
}
