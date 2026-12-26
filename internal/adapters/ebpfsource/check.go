//go:build linux && amd64

/*
 * @file check.go
 * @brief Loads the kernel programs without attaching them, to learn whether this kernel accepts them.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"fmt"

	"github.com/cilium/ebpf/rlimit"
)

// Check loads the programs and maps into the running kernel and releases them
// at once. Nothing is attached, so no event is captured. A nil error means the
// verifier of this kernel accepts the sensor, which no amount of reading
// version numbers can promise.
func Check() error {
	return check(false)
}

// check loads the programs and releases them, with or without the ones that
// refuse an execution.
func check(block bool) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return wrapLoadError("lift the memlock limit", err)
	}
	spec, err := loadShellwatch()
	if err != nil {
		return fmt.Errorf("parse the embedded BPF object: %w", err)
	}
	if err := setOverlay(spec); err != nil {
		return err
	}
	objs, err := load(spec, block)
	if err != nil {
		return wrapLoadError("load the BPF programs", err)
	}
	return objs.Close()
}
