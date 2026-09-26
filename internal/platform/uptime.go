package platform

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Uptime is how long the system has been up, from /proc/uptime. It returns
// a large value when unknown (not Linux), so nothing is treated as a boot.
func Uptime() time.Duration {
	if d, ok := ReadUptime(); ok {
		return d
	}
	return 1 << 62
}

// ReadUptime is how long the system has been up, and false when
// /proc/uptime cannot be read.
func ReadUptime() (time.Duration, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, false
	}
	s, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(s * float64(time.Second)), true
}
