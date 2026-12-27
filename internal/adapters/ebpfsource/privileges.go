//go:build linux && (amd64 || arm64)

/*
 * @file privileges.go
 * @brief Gives up the privileges that took to load the kernel programs, once they are in place.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/adapters/privilege"
)

// GiveUpPrivileges leaves the process with the capabilities that the source
// still needs, which on a recent kernel are none. It is for good.
//
// What comes after this is the part that reads names, paths and arguments that
// whoever is watched has chosen. A mistake there should not be one in a
// process that can load programs into the kernel.
func (s *Source) GiveUpPrivileges() error {
	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		return fmt.Errorf("read the version of the kernel: %w", err)
	}
	if err := privilege.Keep(neededAfterStart(unix.ByteSliceToString(name.Release[:]))...); err != nil {
		return err
	}
	return s.stillWorks()
}

// neededAfterStart returns the capabilities without which a kernel does not
// let a process use the maps and iterators that it has open.
//
// With kernel.unprivileged_bpf_disabled set, which most distributions do, an
// old kernel refuses every use of bpf(2) without CAP_BPF. Linux 5.19 began to
// refuse only what creates something. The first version that the tests run on
// after that one is 6.1. A distribution can have the change in an older
// version, and then this keeps a capability that it could do without.
func neededAfterStart(release string) []int {
	var major, minor int
	if n, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil || n != 2 || major < 6 || major == 6 && minor < 1 {
		return []int{unix.CAP_BPF}
	}
	return nil
}

// stillWorks does what the source does with the kernel after its start. A
// kernel that asks for more than was kept has to be found out now, and not when
// the first question has no answer.
func (s *Source) stillWorks() error {
	if _, err := s.Lost(); err != nil {
		return fmt.Errorf("without the privileges that were given up: %w", err)
	}
	rd, err := s.holders.Open()
	if err != nil {
		return fmt.Errorf("without the privileges that were given up: open the file iterator: %w", err)
	}
	return rd.Close()
}
