//go:build !linux

package platform

import "syscall"

// TailscaleBypassMark matches the Linux value; unused elsewhere.
const TailscaleBypassMark = 0x80000

// MarkControl is a no-op outside Linux, which has no firewall marks.
func MarkControl(uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}
