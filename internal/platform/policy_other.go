//go:build !linux

package platform

import "errors"

// ReadPolicy is only implemented on Linux, where policy routing exists.
func ReadPolicy() (Policy, error) {
	return Policy{}, errors.New("policy routing is only readable on Linux")
}

// AddBlackholeRule is only implemented on Linux.
func AddBlackholeRule(uint32, string) error {
	return errors.New("policy routing is only writable on Linux")
}

// DeleteBlackholeRule is only implemented on Linux.
func DeleteBlackholeRule(uint32, string) error {
	return errors.New("policy routing is only writable on Linux")
}
