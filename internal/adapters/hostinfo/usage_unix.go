//go:build unix

/*
 * @file usage_unix.go
 * @brief What this process has cost the machine.
 * @author Santiago Caicedo
 */

package hostinfo

import (
	"runtime"
	"syscall"
	"time"
)

// Usage returns the processor time that this process has used and the most
// memory it has had, in bytes. Both are zero if the system does not say.
func Usage() (cpu time.Duration, maxMemory uint64) {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		return 0, 0
	}
	maxMemory = uint64(max(u.Maxrss, 0)) //nolint:gosec // not negative
	if runtime.GOOS != "darwin" {
		maxMemory *= 1024 // the others count in KiB
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano()), maxMemory
}
