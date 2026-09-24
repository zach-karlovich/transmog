//go:build linux

package platform

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// AddBlackholeRule installs `ip rule add iif <iif> priority <prio> blackhole`.
// It needs CAP_NET_ADMIN (root on the router).
func AddBlackholeRule(prio uint32, iif string) error {
	return ruleRequest(syscall.RTM_NEWRULE, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, prio, iif)
}

// DeleteBlackholeRule removes a rule installed by AddBlackholeRule.
func DeleteBlackholeRule(prio uint32, iif string) error {
	return ruleRequest(syscall.RTM_DELRULE, 0, prio, iif)
}

func ruleRequest(typ uint16, flags uint16, prio uint32, iif string) error {
	// struct fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags.
	payload := []byte{syscall.AF_INET, 0, 0, 0, 0, 0, 0, byte(ActBlackhole), 0, 0, 0, 0}
	payload = append(payload, attr(fraPriority, u32bytes(prio))...)
	payload = append(payload, attr(fraIIFName, append([]byte(iif), 0))...)

	msg := make([]byte, nlmsgHeaderLen, nlmsgHeaderLen+len(payload))
	binary.NativeEndian.PutUint32(msg[0:4], uint32(nlmsgHeaderLen+len(payload)))
	binary.NativeEndian.PutUint16(msg[4:6], typ)
	binary.NativeEndian.PutUint16(msg[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|flags)
	binary.NativeEndian.PutUint32(msg[8:12], 1) // sequence number
	msg = append(msg, payload...)

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink bind: %w", err)
	}
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink send: %w", err)
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return fmt.Errorf("netlink receive: %w", err)
	}
	return ackError(buf[:n])
}

// ackError reads the NLMSG_ERROR acknowledgement: errno 0 means success.
func ackError(b []byte) error {
	if len(b) < nlmsgHeaderLen+4 || binary.NativeEndian.Uint16(b[4:6]) != nlmsgError {
		return fmt.Errorf("netlink: unexpected reply")
	}
	if errno := int32(binary.NativeEndian.Uint32(b[nlmsgHeaderLen:])); errno != 0 {
		return syscall.Errno(-errno)
	}
	return nil
}

func attr(typ uint16, val []byte) []byte {
	b := make([]byte, rtattrHeaderLen, rtattrHeaderLen+len(val)+3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(rtattrHeaderLen+len(val)))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func u32bytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}
