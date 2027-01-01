//go:build linux

package platform

import (
	"fmt"
	"syscall"
)

// wgTimeout bounds each wait for the kernel's answer.
const wgTimeout = 2

// ReadWireGuard returns every WireGuard interface with its peers. Finding
// the interfaces needs no privileges; reading one needs CAP_NET_ADMIN (root
// on the router), because the answer includes its keys (see wireguard.go:
// they are never kept). With no WireGuard interface it returns nothing and
// asks the kernel nothing more, so the wireguard module is never loaded by
// the question.
func ReadWireGuard() ([]WGDevice, error) {
	links, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	names, err := parseWireGuardLinks(links)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_GENERIC)
	if err != nil {
		return nil, fmt.Errorf("wireguard: socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("wireguard: bind: %w", err)
	}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: wgTimeout})

	fam, err := genlAsk(fd, genlIDCtrl, genlRequest(genlIDCtrl, syscall.NLM_F_REQUEST, ctrlCmdGetFam, 1, stringAttr(ctrlAttrFamName, wgFamilyName)), false)
	if err != nil || len(fam) == 0 {
		return nil, fmt.Errorf("wireguard: find the netlink family: %v", err)
	}
	family, err := parseGenlFamily(fam[0])
	if err != nil {
		return nil, fmt.Errorf("wireguard: %w", err)
	}
	var out []WGDevice
	for _, name := range names {
		msgs, err := genlAsk(fd, family, genlRequest(family, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, wgCmdGetDevice, wgGenlVersion, stringAttr(wgDeviceIfname, name)), true)
		var d WGDevice
		if err == nil {
			d, err = parseWGDevice(msgs)
		}
		wipe(msgs...) // the answer held the interface's keys
		if err != nil {
			return out, fmt.Errorf("wireguard: read %s: %w", name, err)
		}
		out = append(out, d)
	}
	return out, nil
}

// genlAsk sends one request and collects the payloads of the answer. A
// dump ends with NLMSG_DONE; a plain request is answered by one datagram.
func genlAsk(fd int, family uint16, req []byte, dump bool) ([][]byte, error) {
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out [][]byte
	buf := make([]byte, 64<<10)
	defer wipe(buf)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			wipe(out...)
			return nil, err
		}
		payloads, done, errno, err := splitGenl(buf[:n], family)
		if err != nil {
			wipe(out...)
			return nil, err
		}
		if errno != 0 {
			wipe(append(out, payloads...)...)
			return nil, syscall.Errno(errno)
		}
		out = append(out, payloads...)
		if done || !dump {
			return out, nil
		}
	}
}
