//go:build linux && (amd64 || arm64)

/*
 * @file self.go
 * @brief Tells the kernel programs which process the sensor is, so that the programs it loads itself are not reported.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// selfNamespace is the pid namespace of this process, as a file.
const selfNamespace = "/proc/self/ns/pid"

// setSelf writes who the sensor is into the constants of the programs: its
// process id, and the pid namespace that the id is of. The kernel side asks
// for the id of the current task in that namespace, so it is right also when
// the sensor runs in a container with a pid namespace of its own.
func setSelf(spec *ebpf.CollectionSpec) error {
	var st unix.Stat_t
	if err := unix.Stat(selfNamespace, &st); err != nil {
		return wrapLoadError("identify the pid namespace of the sensor", &os.PathError{Op: "stat", Path: selfNamespace, Err: err})
	}
	// The kernel compares with its own form of a device number.
	dev := uint64(unix.Major(st.Dev))<<20 | uint64(unix.Minor(st.Dev))
	for name, value := range map[string]any{
		"sw_self_pid":    uint32(os.Getpid()), //nolint:gosec // a pid is not negative
		"sw_self_ns_dev": dev,
		"sw_self_ns_ino": st.Ino,
	} {
		v := spec.Variables[name]
		if v == nil {
			return fmt.Errorf("the embedded BPF object has no constant %s", name)
		}
		if err := v.Set(value); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}
