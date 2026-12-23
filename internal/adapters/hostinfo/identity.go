/*
 * @file identity.go
 * @brief What tells this machine, and this boot of it, from any other.
 * @author Santiago Caicedo
 */

package hostinfo

import (
	"os"
	"strings"
)

// bootIDPath is where the kernel says the id it made for itself when it
// started.
const bootIDPath = "/proc/sys/kernel/random/boot_id"

// Identity returns the name of the machine and the id of its boot. One that
// cannot be read is empty.
func Identity() (hostname, bootID string) {
	hostname, _ = os.Hostname()
	if data, err := os.ReadFile(bootIDPath); err == nil {
		bootID = strings.TrimSpace(string(data))
	}
	return hostname, bootID
}
