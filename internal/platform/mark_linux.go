//go:build linux

package platform

import "syscall"

// TailscaleBypassMark is the firewall mark tailscaled puts on its own
// sockets; rules 5210/5269 send marked packets to the main table.
const TailscaleBypassMark = 0x80000

// MarkControl returns a net.Dialer Control function that sets SO_MARK on
// the socket (needs CAP_NET_ADMIN). With tailscaled's bypass mark (0x80000)
// the routing rules send the connection out the WAN even while an exit node
// carries everything else.
func MarkControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return serr
	}
}
