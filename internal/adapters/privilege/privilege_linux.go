/*
 * @file privilege_linux.go
 * @brief Gives up the capabilities that a process does not need any more, and the user it started as, in all of
 *        its threads.
 * @author Santiago Caicedo
 */

// Package privilege gives up privileges that are not needed any more.
package privilege

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Keep makes the capabilities in keep the only ones that this process has, if
// it has them, and leaves it without a way to get others: it can run no program
// that gives them.
//
// Linux gives capabilities to threads, and a Go program has as many as the
// runtime likes. The change is made in all of them or the program ends.
func Keep(keep ...int) error {
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); errno != 0 {
		return fmt.Errorf("give up new privileges: %w", errno)
	}
	have, err := Permitted()
	if err != nil {
		return err
	}
	var want uint64
	for _, c := range keep {
		want |= 1 << c
	}
	want &= have

	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{
		{Effective: uint32(want), Permitted: uint32(want)},             //nolint:gosec // the low half
		{Effective: uint32(want >> 32), Permitted: uint32(want >> 32)}, //nolint:gosec // the high half
	}
	_, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0) //nolint:gosec // the kernel reads both
	runtime.KeepAlive(&header)
	runtime.KeepAlive(&data)
	if errno != 0 {
		return fmt.Errorf("give up capabilities: %w", errno)
	}
	return nil
}

// Become makes this process run as another user, with the group of the same
// number and no other group, in all of its threads. It is for a process that
// had to start as root to be given capabilities at all, as in a container.
// The process needs CAP_SETUID and CAP_SETGID, and has to call Keep afterwards:
// the capabilities that it may use stay as they were, so that Keep can choose
// among them, and the ones in use are gone.
//
// A process that changes its user is treated by the kernel as one that holds
// secrets, and the files about itself in /proc become those of root. It is
// told that this one holds none, as a process that started as that user would
// not.
func Become(id uint32) error {
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 1, 0); errno != 0 {
		return fmt.Errorf("keep the capabilities across the change of user: %w", errno)
	}
	// The calls of the syscall package change every thread. Those of
	// golang.org/x/sys/unix change one.
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("give up the groups: %w", err)
	}
	if err := syscall.Setresgid(int(id), int(id), int(id)); err != nil {
		return fmt.Errorf("become group %d: %w", id, err)
	}
	if err := syscall.Setresuid(int(id), int(id), int(id)); err != nil {
		return fmt.Errorf("become user %d: %w", id, err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("own the files of this process in /proc: %w", err)
	}
	return nil
}

// Permitted returns the capabilities that this process may use, one bit each.
func Permitted() (uint64, error) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return 0, fmt.Errorf("read the capabilities of this process: %w", err)
	}
	return uint64(data[1].Permitted)<<32 | uint64(data[0].Permitted), nil
}
