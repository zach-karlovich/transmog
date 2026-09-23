//go:build unix

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// kickSignal turns SIGUSR1 into a "run now" request. The WAN-up hotplug
// script sends it, so a new uplink is checked within seconds.
func kickSignal(ctx context.Context) <-chan struct{} {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	kick := make(chan struct{}, 1)
	go func() {
		defer signal.Stop(sig)
		for {
			select {
			case <-ctx.Done():
				return
			case <-sig:
				select {
				case kick <- struct{}{}:
				default: // a run is already queued
				}
			}
		}
	}()
	return kick
}
