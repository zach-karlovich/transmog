//go:build mips || mipsle

package platform

// ComputerMode is false in the builds for MIPS, which only routers use:
// their flash is the smallest transmog runs on, and the router binary has
// to stay under 10 MiB (make size). Nothing that runs on a router is left
// out. See computermode.go.
const ComputerMode = false
