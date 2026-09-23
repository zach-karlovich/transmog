//go:build !darwin && !linux

package ui

import "os"

// terminalWidth is not implemented on this OS; COLUMNS or the default applies.
func terminalWidth(*os.File) (int, bool) { return 0, false }
