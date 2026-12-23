/*
 * @file event.go
 * @brief Vocabulary of the sensor: the facts captured in the kernel, in a form that depends on nothing else.
 * @author Santiago Caicedo
 */

// Package domain holds the vocabulary of the sensor: the facts captured in the
// kernel and what is concluded from them. It depends on nothing else in the
// module.
package domain

import (
	"fmt"
	"time"
)

// ProcKey identifies a process for as long as the machine stays up. The kernel
// reuses pids, so the start time is part of the identity.
type ProcKey struct {
	// PID is the thread group id as seen from the initial pid namespace.
	PID uint32
	// StartNs is the CLOCK_BOOTTIME reading, in nanoseconds, at which the
	// process started.
	StartNs uint64
}

// Kind says which fact an Event carries.
type Kind uint8

// Kinds of event.
const (
	// KindExec is a process that replaced its image.
	KindExec Kind = iota + 1
)

// kindNames maps each kind to the name used in logs and recordings.
var kindNames = map[Kind]string{
	KindExec: "exec",
}

// String returns the name used in logs and recordings.
func (k Kind) String() string {
	if name, ok := kindNames[k]; ok {
		return name
	}
	return fmt.Sprintf("kind(%d)", uint8(k))
}

// ParseKind is the inverse of Kind.String for the known kinds.
func ParseKind(name string) (Kind, bool) {
	for k, n := range kindNames {
		if n == name {
			return k, true
		}
	}
	return 0, false
}

// Event is one fact captured in the kernel. Exactly one payload field is set:
// the one that matches Kind.
type Event struct {
	Kind Kind
	// BootNs is the CLOCK_BOOTTIME reading taken by the kernel hook. It is what
	// orders events; it does not jump when the wall clock is adjusted.
	BootNs uint64
	// Time is the wall-clock time of the same instant, for people.
	Time time.Time

	Exec *Exec
}

// Exec is a process that replaced its image. It is captured after the point of
// no return of execve, so it describes what is going to run.
//
// Comm and Filename are bytes chosen by whoever started the process: they may
// not be valid UTF-8 and must be escaped before they reach a terminal.
type Exec struct {
	Proc   ProcKey
	Parent ProcKey
	// UID and EUID are the real and effective user ids in the initial user
	// namespace.
	UID  uint32
	EUID uint32
	// Comm is the short task name the kernel keeps, at most 15 bytes.
	Comm string
	// Filename is the path as it was given to execve; it can be relative.
	Filename string
	// FilenameTruncated is set when the path did not fit in the record.
	FilenameTruncated bool
}
