package platform

import (
	"os"
	"path/filepath"
	"strings"
)

// ProcessNames lists the command names (/proc/<pid>/comm) of running
// processes. Linux only; elsewhere /proc is absent and the list is empty.
func ProcessNames() ([]string, error) {
	paths, err := filepath.Glob("/proc/[0-9]*/comm")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			out = append(out, strings.TrimSpace(string(b)))
		}
	}
	return out, nil
}
