//go:build !mips && !mipsle

package platform

// ComputerMode reports whether this build can judge a computer on its own
// (its VPN or exit node), besides a router and the laptop behind one. It
// is a constant, so that in a build without it (computermode_router.go)
// the compiler drops every branch guarded by it and the linker leaves the
// code of that mode out of the binary.
const ComputerMode = true
