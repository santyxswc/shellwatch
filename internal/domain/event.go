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

// IsZero reports whether the key identifies no process.
func (k ProcKey) IsZero() bool {
	return k == ProcKey{}
}

// FileID identifies a file by the device of its filesystem and its inode
// number. Unlike a path it cannot be redirected with a link or a mount, which
// is why decisions are keyed on it and paths are only shown.
type FileID struct {
	Dev uint32
	Ino uint64
}

// IsZero reports whether the id identifies no file.
func (f FileID) IsZero() bool {
	return f == FileID{}
}

// Kind says which fact an Event carries.
type Kind uint8

// Kinds of event.
const (
	// KindExec is a process that replaced its image.
	KindExec Kind = iota + 1
	// KindFork is a new process. Threads are not reported.
	KindFork
	// KindExit is a process whose last thread ended.
	KindExit
	// KindSnapshot is a process that was already running when the sensor
	// started.
	KindSnapshot
	// KindCgroup is a control group that was created, or that already existed
	// when the sensor started.
	KindCgroup
	// KindCgroupGone is a control group that was removed.
	KindCgroupGone
	// KindLoss says that some events were not reported: the stream has a hole
	// somewhere before this event.
	KindLoss
	// KindHoldings is the answer to a Question: who held what at one instant.
	KindHoldings
	// KindCreds is a process that was given credentials that hold more than
	// the ones it had.
	KindCreds
	// KindCode is a process with privileges that a program gave it, which
	// runs code that somebody other than root can write.
	KindCode
	// KindHelpers is which programs the kernel is set up to start by itself.
	// It comes once, when the sensor starts.
	KindHelpers
	// KindRefused is a process that asked for the execution of a program and
	// was told no by the sensor.
	KindRefused
	// KindPod is which pod of Kubernetes a control group belongs to, as the
	// files of the node say. The sensor makes it, not the kernel.
	KindPod
	// KindModule is a module that the kernel took from a process.
	KindModule
	// KindBPF is a BPF program that the kernel took from a process.
	KindBPF
	// KindAccount is a change to a file of /etc or of /etc/sudoers.d of the
	// machine, where the files of the accounts are.
	KindAccount
)

// kindNames maps each kind to the name used in logs and recordings.
var kindNames = map[Kind]string{
	KindExec:       "exec",
	KindFork:       "fork",
	KindExit:       "exit",
	KindSnapshot:   "snapshot",
	KindCgroup:     "cgroup",
	KindCgroupGone: "cgroup_gone",
	KindLoss:       "loss",
	KindHoldings:   "holdings",
	KindCreds:      "creds",
	KindCode:       "code",
	KindHelpers:    "helpers",
	KindRefused:    "refused",
	KindPod:        "pod",
	KindModule:     "module",
	KindBPF:        "bpf",
	KindAccount:    "account",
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

	Exec       *Exec
	Fork       *Fork
	Exit       *Exit
	Snapshot   *Snapshot
	Cgroup     *Cgroup
	CgroupGone *CgroupGone
	Loss       *Loss
	Holdings   *Holdings
	Creds      *Creds
	Code       *Code
	Helpers    *Helpers
	Refused    *Refused
	Pod        *Pod
	Module     *Module
	BPF        *BPFProgram
	Account    *AccountChange
}

// Process is what the kernel knows about a process at the instant of an
// event.
//
// Comm is chosen by the process itself: it may not be valid UTF-8, it must be
// escaped before it reaches a terminal and it must never decide anything.
type Process struct {
	// Key identifies the process and Parent the process that the kernel
	// considers its parent at that instant.
	Key    ProcKey
	Parent ProcKey
	// UID and EUID are the real and effective user ids in the initial user
	// namespace.
	UID  uint32
	EUID uint32
	// Comm is the short task name the kernel keeps, at most 15 bytes.
	Comm string
	// Exe identifies the file the process is running. It is zero for a kernel
	// thread. For a script it is the interpreter.
	Exe FileID
	// ExeLayer is, when that file is on an overlay as those of a container
	// are, the file of the layer that the overlay shows. It is the same one
	// for every container of an image, until the container changes it. It is
	// zero when there is no overlay or it could not be read.
	ExeLayer FileID
	// ExeSize is the size of that file in bytes. A copy of a program has the
	// same one, whatever it is called.
	ExeSize uint64
	// ExeOwner is the user id that owns that file and ExeMode its mode bits,
	// set-user-ID and set-group-ID included.
	ExeOwner uint32
	ExeMode  uint32
	// KernelThread is set for a thread of the kernel itself.
	KernelThread bool
	// CgroupID identifies the control group, in the unified hierarchy, that
	// the process is in. It is zero when unknown.
	CgroupID uint64
	// MntNS and PidNS are the inode numbers of the mount namespace of the
	// process and of the pid namespace its children are created in.
	MntNS uint32
	PidNS uint32
	// Stdio is what descriptors 0, 1 and 2 referred to at the instant of the
	// event.
	Stdio [StdioFDs]Descriptor
}

// Exec is a process that replaced its image. It is captured after the point of
// no return of execve, so it describes what is going to run.
//
// Filename and Args are bytes chosen by whoever started the process: they may
// not be valid UTF-8 and must be escaped before they reach a terminal.
type Exec struct {
	Process
	// Filename is the path as it was given to execve; it can be relative. For
	// a script it is the script, while Process.Exe is its interpreter.
	Filename string
	// FilenameTruncated is set when the path did not fit in the record.
	FilenameTruncated bool
	// ExeName is the name that the file of the image has in its directory.
	// Filename is what the caller wrote, and a link of any name leads to any
	// file; this is the name of the file that was reached. For a script it is
	// the name of its interpreter. It is cut at 63 bytes, and it is empty when
	// the kernel did not give it.
	ExeName string
	// Args is the argument vector the new image starts with, argv[0] included.
	Args []string
	// ArgsTruncated is set when the arguments did not fit in the record; the
	// last element may then be cut short.
	ArgsTruncated bool
	// Helper is set when the kernel started the program by itself, in a process
	// that it created for that, and not at the request of another one.
	Helper bool
	// Nameless is set when the file of the image had no name in any directory
	// at the instant it was executed: it was removed while somebody held it
	// open, or it never had one. Nobody can go and look at such a file.
	Nameless bool
	// Anonymous is set when that file never was in a directory at all, as one
	// that memfd_create makes in the memory of the machine.
	Anonymous bool
	// ExeFS is the magic number of the file system that the file of the image
	// is in. It is zero when the kernel side did not say.
	ExeFS uint32
	// DirOwner is the user id that owns the directory that file is in, and
	// DirMode the type and permission bits of the directory. DirMode is zero
	// when the directory is not known, and for a file that is in none.
	DirOwner uint32
	DirMode  uint32
}

// Fork is a new process, described as it was when the kernel finished creating
// it: a copy of its parent.
type Fork struct {
	Process
}

// Exit is a process whose last thread ended.
type Exit struct {
	Proc ProcKey
	// Code is the wait status of the process: the exit status in bits 8 to 15
	// and, when a signal ended it, the signal number in the low 7 bits.
	Code uint32
}

// ExitStatus returns the value the process passed to exit.
func (e Exit) ExitStatus() uint8 {
	return uint8(e.Code >> 8 & 0xff)
}

// Signal returns the number of the signal that ended the process, or 0 when it
// ended on its own.
func (e Exit) Signal() uint8 {
	return uint8(e.Code & 0x7f)
}

// Snapshot is a process that was already running when the sensor started.
type Snapshot struct {
	Process
	// ExePath is the path of the file in Process.Exe as the sensor resolved it
	// when it started. It is empty when it could not be resolved, and it is
	// for display only.
	ExePath string
	// Args is the argument vector of the process as the sensor read it when
	// it started, and ArgsTruncated says it did not fit. A process can rewrite
	// its own arguments, so unlike those of an execution these are what it
	// shows and not necessarily what it was started with.
	Args          []string
	ArgsTruncated bool
}

// Cgroup is a control group of the unified hierarchy.
type Cgroup struct {
	// ID is the id the kernel gives the group. Ids are not reused while the
	// machine stays up.
	ID uint64
	// Path is the path of the group from the root of the hierarchy, such as
	// /system.slice/docker-<id>.scope.
	Path string
	// PathTruncated is set when the path did not fit in the record.
	PathTruncated bool
	// Existing is set when the group already existed when the sensor started,
	// and clear when the sensor saw it being created.
	Existing bool
}

// CgroupGone is a control group that was removed.
type CgroupGone struct {
	ID uint64
}

// Loss says how many events were not reported, by kind, since the previous Loss
// event or since the sensor started: they did not fit in the ring, or the kernel
// skipped the hook.
type Loss struct {
	Lost map[Kind]uint64
}

// Total returns the number of events lost, of any kind.
func (l Loss) Total() uint64 {
	var n uint64
	for _, c := range l.Lost {
		n += c
	}
	return n
}
