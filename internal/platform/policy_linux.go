//go:build linux

package platform

import (
	"fmt"
	"net"
	"syscall"
)

// ReadPolicy dumps the IPv4 policy rules and the routes of every table over
// netlink. Read-only; no special privileges are needed.
func ReadPolicy() (Policy, error) {
	rules, err := syscall.NetlinkRIB(syscall.RTM_GETRULE, syscall.AF_INET)
	if err != nil {
		return Policy{}, fmt.Errorf("read ip rules: %w", err)
	}
	routes, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET)
	if err != nil {
		return Policy{}, fmt.Errorf("read routes: %w", err)
	}
	names := map[int]string{}
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifc := range ifs {
			names[ifc.Index] = ifc.Name
		}
	}
	return ParsePolicy(rules, routes, func(i int) string {
		if n, ok := names[i]; ok {
			return n
		}
		return fmt.Sprintf("if%d", i)
	})
}
