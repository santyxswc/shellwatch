//go:build linux && (amd64 || arm64)

/*
 * @file floor.go
 * @brief Says, before anything is loaded, whether the running kernel is too old to attach the programs on this
 *        architecture, and what a refusal to attach one means there.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// floor is the oldest kernel that can attach the programs on one
// architecture. The zero value is no floor at all.
type floor struct {
	major, minor int
	// needs is what a kernel must be built with besides being new enough.
	needs string
}

// probedFunction is the kernel function the attachment is tried on. The
// sensor attaches to it anyway, so it is there wherever the sensor runs.
const probedFunction = "commit_creds"

// kernelRelease returns the release of the running kernel.
func kernelRelease() (string, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", fmt.Errorf("read the release of the kernel: %w", err)
	}
	return unix.ByteSliceToString(uts.Release[:]), nil
}

// releaseNumbers returns the first two numbers of a kernel release, and false
// when it does not start with two numbers.
func releaseNumbers(release string) (major, minor int, ok bool) {
	first, rest, found := strings.Cut(release, ".")
	if !found {
		return 0, 0, false
	}
	end := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' })
	if end >= 0 {
		rest = rest[:end]
	}
	major, errMajor := strconv.Atoi(first)
	minor, errMinor := strconv.Atoi(rest)
	if errMajor != nil || errMinor != nil || major < 0 {
		return 0, 0, false
	}
	return major, minor, true
}

// check returns an error that matches ErrCannotAttach when a release is older
// than the floor. A release that cannot be read as numbers is let through:
// the kernel then answers for itself.
func (f floor) check(release string) error {
	major, minor, ok := releaseNumbers(release)
	if !ok || major > f.major || (major == f.major && minor >= f.minor) {
		return nil
	}
	return fmt.Errorf("%w: Linux %s is older than %d.%d, the first kernel of this architecture that can",
		ErrCannotAttach, strconv.QuoteToASCII(release), f.major, f.minor)
}

// explain says what a refusal to attach a program means on an architecture
// with a floor. The kernel answers only that it does not support it; which of
// its options is missing is known from its sources. Any other error, and every
// error where there is no floor, is returned as it came.
func (f floor) explain(err error) error {
	if f == (floor{}) || !errors.Is(err, ebpf.ErrNotSupported) {
		return err
	}
	return fmt.Errorf("%w: it takes Linux %d.%d or newer built with %s (%w)", ErrCannotAttach, f.major, f.minor, f.needs, err)
}

// supported reports whether the running kernel is new enough to attach the
// programs, before anything is loaded into it.
func supported() error {
	if attachFloor == (floor{}) {
		return nil
	}
	release, err := kernelRelease()
	if err != nil {
		return err
	}
	return attachFloor.check(release)
}

// probeAttach attaches a program that does nothing to a kernel function and
// detaches it at once, where the architecture has a floor. A kernel can be new
// enough and still be built without what it takes, and it says so only when a
// program is attached, which loading the programs of the sensor never does.
func probeAttach() error {
	if attachFloor == (floor{}) {
		return nil
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "sw_probe",
		Type:         ebpf.Tracing,
		AttachType:   ebpf.AttachTraceFEntry,
		AttachTo:     probedFunction,
		License:      "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	})
	if err != nil {
		return wrapLoadError("load a program that does nothing", err)
	}
	defer prog.Close() //nolint:errcheck // nothing to do about a program that is released anyway
	l, err := link.AttachTracing(link.TracingOptions{Program: prog})
	if err != nil {
		return wrapLoadError("attach to "+probedFunction, attachFloor.explain(err))
	}
	return l.Close()
}
