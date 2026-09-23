//go:build !unix

package main

import "context"

// kickSignal has no signal to listen for off unix; runs are scheduled or
// started from the page.
func kickSignal(context.Context) <-chan struct{} { return nil }
