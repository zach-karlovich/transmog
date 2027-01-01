//go:build !linux

package platform

// ReadWireGuard is only implemented on Linux.
func ReadWireGuard() ([]WGDevice, error) { return nil, ErrNoWireGuard }
