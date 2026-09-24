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
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 1 << 62
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 1 << 62
	}
	s, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 1 << 62
	}
	return time.Duration(s * float64(time.Second))
}
