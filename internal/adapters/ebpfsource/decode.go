//go:build linux && (amd64 || arm64)

/*
 * @file decode.go
 * @brief Turns the raw records of the kernel programs into domain events. Pure code: it is tested and fuzzed
 *        without a kernel.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Layout facts taken from the generated types, so they cannot drift from the C
// header.
const (
	hdrSize      = int(unsafe.Sizeof(shellwatchSwEventHdr{}))
	kindOffset   = int(unsafe.Offsetof(shellwatchSwEventHdr{}.Kind))
	snapshotSize = int(unsafe.Sizeof(shellwatchSwSnapshotRecord{}))
)

// Flag bits, mirrored from bpf/events.h.
const (
	taskKernelThread      = 1 << 0
	execFilenameTruncated = 1 << 0
	execArgsTruncated     = 1 << 1
	execHelper            = 1 << 2
	execNoName            = 1 << 3
	execNoDir             = 1 << 4
	cgroupPathTruncated   = 1 << 0
	credMapsRoot          = 1 << 0
	credsInExec           = 1 << 0
	credsProgramUnknown   = 1 << 1
	credsFound            = 1 << 2
	credsInPlace          = 1 << 3
	codeInExec            = 1 << 0
	codeExecuted          = 1 << 1
	codeHelper            = 1 << 2
	refusedFile           = 1 << 0
	refusedAsker          = 1 << 1
	refusedTruncated      = 1 << 2
	moduleFromFile        = 1 << 0
	moduleFromMemory      = 1 << 1
	moduleNoName          = 1 << 2
	moduleNoDir           = 1 << 3
	moduleKept            = 1 << 4
	moduleSigChecked      = 1 << 5
	moduleSigned          = 1 << 6
	accountCreated        = 1 << 0
	accountWriteOnly      = 1 << 1
	accountOtherHere      = 1 << 2
	accountNameTruncated  = 1 << 3
	accountOtherTruncated = 1 << 4
	accountMapped         = 1 << 5
)

// wireKinds maps the kinds of the wire format to the domain ones.
var wireKinds = map[shellwatchSwEventKind]domain.Kind{
	shellwatchSwEventKindSW_EVENT_EXEC:         domain.KindExec,
	shellwatchSwEventKindSW_EVENT_FORK:         domain.KindFork,
	shellwatchSwEventKindSW_EVENT_EXIT:         domain.KindExit,
	shellwatchSwEventKindSW_EVENT_CGROUP_MKDIR: domain.KindCgroup,
	shellwatchSwEventKindSW_EVENT_CGROUP_RMDIR: domain.KindCgroupGone,
	shellwatchSwEventKindSW_EVENT_CREDS:        domain.KindCreds,
	shellwatchSwEventKindSW_EVENT_CODE:         domain.KindCode,
	shellwatchSwEventKindSW_EVENT_REFUSED:      domain.KindRefused,
	shellwatchSwEventKindSW_EVENT_MODULE:       domain.KindModule,
	shellwatchSwEventKindSW_EVENT_BPF:          domain.KindBPF,
	shellwatchSwEventKindSW_EVENT_ACCOUNT:      domain.KindAccount,
}

// errShortRecord is returned for a record smaller than its kind requires.
var errShortRecord = errors.New("record is shorter than its kind requires")

// bootClock converts kernel CLOCK_BOOTTIME readings to wall-clock time.
type bootClock struct {
	// offset is what has to be added to a boot-time reading, in nanoseconds,
	// to obtain Unix time.
	offset int64
}

// newBootClock samples both clocks once. Later adjustments of the wall clock
// are not followed; events are ordered by their boot-time reading anyway.
func newBootClock() (bootClock, error) {
	boot, err := bootNow()
	if err != nil {
		return bootClock{}, err
	}
	return bootClock{offset: time.Now().UnixNano() - int64(boot)}, nil //nolint:gosec // nanoseconds since boot fit in int64 for centuries
}

// bootNow reads CLOCK_BOOTTIME, the clock the kernel programs stamp records
// with.
func bootNow() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, fmt.Errorf("read CLOCK_BOOTTIME: %w", err)
	}
	return uint64(ts.Nano()), nil //nolint:gosec // a clock reading is not negative
}

// wall returns the wall-clock time of a boot-time reading.
func (c bootClock) wall(bootNs uint64) time.Time {
	return time.Unix(0, int64(bootNs)+c.offset).UTC() //nolint:gosec // nanoseconds since boot fit in int64 for centuries
}

// event starts an event of the given kind stamped with a boot-time reading.
func (c bootClock) event(kind domain.Kind, bootNs uint64) domain.Event {
	return domain.Event{Kind: kind, BootNs: bootNs, Time: c.wall(bootNs)}
}

// read fills rec, a generated wire struct, from the start of raw.
//
// The bytes are copied as they are. The generated structs have the layout of
// the C ones, with every byte of padding named, and both architectures that
// this is built for are little-endian, as the kernel side is. Reading field by
// field gave the same and took most of the time of the decoder: an exec record
// has more than eight hundred characters, and each was a field.
func read[T any](raw []byte, rec *T) error {
	size := int(unsafe.Sizeof(*rec))
	if len(raw) < size {
		return errShortRecord
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(rec)), size), raw) //nolint:gosec // the bytes of a struct of numbers, and no more than its size
	return nil
}

// decode parses one ring record. The bytes come from the kernel programs of
// this same build, but they are still checked: a malformed record must never
// take the sensor down.
func decode(raw []byte, clock bootClock) (domain.Event, error) {
	if len(raw) < hdrSize {
		return domain.Event{}, errShortRecord
	}
	switch wire := shellwatchSwEventKind(binary.LittleEndian.Uint32(raw[kindOffset:])); wire {
	case shellwatchSwEventKindSW_EVENT_EXEC:
		return decodeExec(raw, clock)
	case shellwatchSwEventKindSW_EVENT_FORK:
		return decodeFork(raw, clock)
	case shellwatchSwEventKindSW_EVENT_EXIT:
		return decodeExit(raw, clock)
	case shellwatchSwEventKindSW_EVENT_CGROUP_MKDIR, shellwatchSwEventKindSW_EVENT_CGROUP_RMDIR:
		return decodeCgroup(raw, clock)
	case shellwatchSwEventKindSW_EVENT_CREDS:
		return decodeCreds(raw, clock)
	case shellwatchSwEventKindSW_EVENT_CODE:
		return decodeCode(raw, clock)
	case shellwatchSwEventKindSW_EVENT_REFUSED:
		return decodeRefused(raw, clock)
	case shellwatchSwEventKindSW_EVENT_MODULE:
		return decodeModule(raw, clock)
	case shellwatchSwEventKindSW_EVENT_BPF:
		return decodeBPF(raw, clock)
	case shellwatchSwEventKindSW_EVENT_ACCOUNT:
		return decodeAccount(raw, clock)
	default:
		return domain.Event{}, fmt.Errorf("unknown record kind %d", wire)
	}
}

// decodeExec parses an exec record.
func decodeExec(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwExecEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindExec, rec.Hdr.TsNs)
	ev.Exec = &domain.Exec{
		Process:           process(&rec.Task),
		Filename:          cString(rec.Filename[:]),
		FilenameTruncated: rec.Flags&execFilenameTruncated != 0,
		ExeName:           cString(rec.ExeName[:]),
		Args:              argv(rec.Args[:], rec.ArgsLen),
		ArgsTruncated:     rec.Flags&execArgsTruncated != 0,
		Helper:            rec.Flags&execHelper != 0,
		Nameless:          rec.Flags&execNoName != 0,
		Anonymous:         rec.Flags&execNoDir != 0,
		ExeFS:             rec.ExeFs,
		DirOwner:          rec.DirOwner,
		DirMode:           rec.DirMode,
	}
	return ev, nil
}

// decodeFork parses a fork record.
func decodeFork(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwForkEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindFork, rec.Hdr.TsNs)
	ev.Fork = &domain.Fork{Process: process(&rec.Task)}
	return ev, nil
}

// decodeExit parses an exit record.
func decodeExit(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwExitEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindExit, rec.Hdr.TsNs)
	ev.Exit = &domain.Exit{Proc: procKey(rec.Proc), Code: rec.ExitCode}
	return ev, nil
}

// decodeCgroup parses the record of a control group that was created or
// removed.
func decodeCgroup(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwCgroupEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	if shellwatchSwEventKind(rec.Hdr.Kind) == shellwatchSwEventKindSW_EVENT_CGROUP_RMDIR {
		ev := clock.event(domain.KindCgroupGone, rec.Hdr.TsNs)
		ev.CgroupGone = &domain.CgroupGone{ID: rec.Id}
		return ev, nil
	}
	ev := clock.event(domain.KindCgroup, rec.Hdr.TsNs)
	ev.Cgroup = &domain.Cgroup{
		ID:            rec.Id,
		Path:          cString(rec.Path[:]),
		PathTruncated: rec.Flags&cgroupPathTruncated != 0,
	}
	return ev, nil
}

// decodeCreds parses the record of a change of credentials.
func decodeCreds(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwCredsEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindCreds, rec.Hdr.TsNs)
	ev.Creds = &domain.Creds{
		Process:        process(&rec.Task),
		Old:            cred(&rec.Before),
		New:            cred(&rec.After),
		InExec:         rec.Flags&credsInExec != 0,
		Program:        programOf(&rec.Program),
		ProgramUnknown: rec.Flags&credsProgramUnknown != 0,
		Found:          rec.Flags&credsFound != 0,
		InPlace:        rec.Flags&credsInPlace != 0,
	}
	ev.Creds.ProgramPath, ev.Creds.ProgramPathTruncated = pathOf(&rec.Path)
	return ev, nil
}

// decodeCode parses the record of a file whose code a process is going to run.
func decodeCode(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwCodeEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	path, truncated := pathOf(&rec.Path)
	ev := clock.event(domain.KindCode, rec.Hdr.TsNs)
	ev.Code = &domain.Code{
		Process:       process(&rec.Task),
		File:          domain.FileID{Dev: rec.File.Dev, Ino: rec.File.Ino},
		Owner:         rec.Owner,
		Group:         rec.Group,
		Mode:          rec.Mode,
		Path:          path,
		PathTruncated: truncated,
		Helper:        rec.Flags&codeHelper != 0,
		Giver:         programOf(&rec.Giver),
		Executed:      rec.Flags&codeExecuted != 0,
		InExec:        rec.Flags&codeInExec != 0,
	}
	return ev, nil
}

// decodeRefused parses the record of an execution that was refused.
func decodeRefused(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwRefusedEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindRefused, rec.Hdr.TsNs)
	ev.Refused = &domain.Refused{
		Process:           process(&rec.Task),
		File:              domain.FileID{Dev: rec.File.Dev, Ino: rec.File.Ino},
		FileLayer:         domain.FileID{Dev: rec.Layer.Dev, Ino: rec.Layer.Ino},
		FileSize:          rec.Size,
		FileOwner:         rec.Owner,
		FileGroup:         rec.Group,
		FileMode:          rec.Mode,
		Filename:          cString(rec.Filename[:]),
		FilenameTruncated: rec.Flags&refusedTruncated != 0,
		Name:              cString(rec.Name[:]),
		Asker:             cString(rec.Asker[:]),
		ByFile:            rec.Flags&refusedFile != 0,
		ByAsker:           rec.Flags&refusedAsker != 0,
	}
	return ev, nil
}

// decodeModule parses the record of a module that the kernel took.
func decodeModule(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwModuleEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindModule, rec.Hdr.TsNs)
	m := &domain.Module{
		Process:    process(&rec.Task),
		Name:       cString(rec.Name[:]),
		Taints:     rec.Taints,
		SigChecked: rec.Flags&moduleSigChecked != 0,
		Signed:     rec.Flags&moduleSigned != 0,
		FromFile:   rec.Flags&moduleFromFile != 0,
		FromMemory: rec.Flags&moduleFromFile == 0 && rec.Flags&moduleFromMemory != 0,
		Release:    cString(rec.Release[:]),
	}
	if m.FromFile {
		m.File = domain.FileID{Dev: rec.File.Dev, Ino: rec.File.Ino}
		m.Owner, m.Group, m.Mode = rec.Owner, rec.Group, rec.Mode
		m.Nameless, m.Anonymous = rec.Flags&moduleNoName != 0, rec.Flags&moduleNoDir != 0
		m.Kept = rec.Flags&moduleKept != 0
		m.DirOwner, m.DirGroup, m.DirMode = rec.DirOwner, rec.DirGroup, rec.DirMode
		m.Path, m.PathTruncated = pathOf(&rec.Path)
	}
	ev.Module = m
	return ev, nil
}

// decodeBPF parses the record of a BPF program that the kernel took.
func decodeBPF(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwBpfEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindBPF, rec.Hdr.TsNs)
	ev.BPF = &domain.BPFProgram{
		Process:    process(&rec.Task),
		ID:         rec.Id,
		Type:       rec.Type,
		AttachType: rec.AttachType,
		Insns:      rec.Insns,
		Name:       cString(rec.Name[:]),
		AttachTo:   cString(rec.AttachTo[:]),
	}
	return ev, nil
}

// decodeAccount parses the record of a change to a file of the directories
// where the accounts are.
func decodeAccount(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwAccountEvent
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindAccount, rec.Hdr.TsNs)
	ev.Account = &domain.AccountChange{
		Process:        process(&rec.Task),
		Dir:            domain.AccountDir(rec.Dir), //nolint:gosec // one of two small numbers
		Name:           cString(rec.Name[:]),
		NameTruncated:  rec.Flags&accountNameTruncated != 0,
		How:            domain.AccountHow(rec.How), //nolint:gosec // one of seven small numbers
		Created:        rec.Flags&accountCreated != 0,
		WriteOnly:      rec.Flags&accountWriteOnly != 0,
		Mapped:         rec.Flags&accountMapped != 0,
		Other:          cString(rec.Other[:]),
		OtherTruncated: rec.Flags&accountOtherTruncated != 0,
		OtherHere:      rec.Flags&accountOtherHere != 0,
		File:           domain.FileID{Dev: rec.File.Dev, Ino: rec.File.Ino},
		Owner:          rec.Owner,
		Group:          rec.Group,
		Mode:           rec.Mode,
		Links:          rec.Nlink,
		Size:           rec.Size,
	}
	return ev, nil
}

// pathOf joins the names that lead to a file, which the kernel wrote starting
// with its own, and reports whether something is missing. Then there is no
// telling where they start, so the path has no slash at the beginning.
func pathOf(rec *shellwatchSwPath) (path string, truncated bool) {
	names := make([]string, 0, len(rec.Name))
	for i := range rec.Name {
		if name := cString(rec.Name[i][:]); name != "" {
			names = append(names, name)
		}
	}
	slices.Reverse(names)
	path, truncated = strings.Join(names, "/"), rec.Truncated != 0
	if !truncated && path != "" {
		path = "/" + path
	}
	return path, truncated
}

// programOf converts what was noted down about a program.
func programOf(p *shellwatchSwProgram) domain.Program {
	return domain.Program{
		File:   domain.FileID{Dev: p.File.Dev, Ino: p.File.Ino},
		Owner:  p.Owner,
		Group:  p.Group,
		Mode:   p.Mode,
		RunsAs: p.RunsAs,

		DirOwner: p.DirOwner,
		DirGroup: p.DirGroup,
		DirMode:  p.DirMode,
	}
}

// cred converts one set of credentials.
func cred(c *shellwatchSwCred) domain.Cred {
	return domain.Cred{
		UID: c.Uid, EUID: c.Euid, SUID: c.Suid, FSUID: c.Fsuid,
		GID: c.Gid, EGID: c.Egid, SGID: c.Sgid, FSGID: c.Fsgid,
		Effective:   domain.CapSet(c.CapEffective),
		Permitted:   domain.CapSet(c.CapPermitted),
		Inheritable: domain.CapSet(c.CapInheritable),
		Bounding:    domain.CapSet(c.CapBounding),
		Ambient:     domain.CapSet(c.CapAmbient),
		UserNS:      c.Userns,
		UserNSLevel: c.UsernsLevel,
		MapsRoot:    c.Flags&credMapsRoot != 0,
	}
}

// decodeSnapshot parses one record written by the task iterator. The path of
// the executable is not part of the record; the caller resolves it.
func decodeSnapshot(raw []byte, clock bootClock) (domain.Event, error) {
	var rec shellwatchSwSnapshotRecord
	if err := read(raw, &rec); err != nil {
		return domain.Event{}, err
	}
	ev := clock.event(domain.KindSnapshot, rec.TsNs)
	ev.Snapshot = &domain.Snapshot{Process: process(&rec.Task)}
	return ev, nil
}

// procKey converts the identity of a process.
func procKey(k shellwatchSwProcKey) domain.ProcKey {
	return domain.ProcKey{PID: k.Pid, StartNs: k.StartNs}
}

// process converts what the kernel read from a task.
func process(t *shellwatchSwTask) domain.Process {
	return domain.Process{
		Key:          procKey(t.Proc),
		Parent:       procKey(t.Parent),
		UID:          t.Uid,
		EUID:         t.Euid,
		Comm:         cString(t.Comm[:]),
		Exe:          domain.FileID{Dev: t.Exe.Dev, Ino: t.Exe.Ino},
		ExeLayer:     domain.FileID{Dev: t.Layer.Dev, Ino: t.Layer.Ino},
		ExeSize:      t.ExeSize,
		ExeOwner:     t.ExeOwner,
		ExeMode:      t.ExeMode,
		KernelThread: t.Flags&taskKernelThread != 0,
		CgroupID:     t.CgroupId,
		MntNS:        t.MntNs,
		PidNS:        t.PidNs,
		Stdio: [domain.StdioFDs]domain.Descriptor{
			descriptor(&t.Stdio[0]),
			descriptor(&t.Stdio[1]),
			descriptor(&t.Stdio[2]),
		},
	}
}

// descriptor converts what the kernel read about a file descriptor.
func descriptor(d *shellwatchSwFd) domain.Descriptor {
	return domain.Descriptor{
		File:    domain.FileID{Dev: d.File.Dev, Ino: d.File.Ino},
		Mode:    d.Mode,
		Rdev:    d.Rdev,
		FSMagic: d.FsMagic,
		Flags:   d.Flags,
		Sock:    socket(&d.Sock),
	}
}

// socket converts what the kernel read about a socket. The addresses mean
// something only for the internet families; for any other they stay zero,
// whatever the record holds.
func socket(s *shellwatchSwSock) domain.Socket {
	out := domain.Socket{Family: s.Family, Type: s.Type, Protocol: s.Protocol, State: s.State}
	switch s.Family {
	case domain.AFInet:
		out.Local = netip.AddrPortFrom(netip.AddrFrom4([4]byte(s.Laddr[:4])), s.Lport)
		out.Remote = netip.AddrPortFrom(netip.AddrFrom4([4]byte(s.Raddr[:4])), s.Rport)
	case domain.AFInet6:
		out.Local = netip.AddrPortFrom(netip.AddrFrom16(s.Laddr), s.Lport)
		out.Remote = netip.AddrPortFrom(netip.AddrFrom16(s.Raddr), s.Rport)
	}
	return out
}

// argv splits the first used bytes of an argument area, where every argument
// ends in a NUL, into the arguments. A last argument that was cut short has no
// terminator and is returned as far as it goes.
func argv(area []int8, used uint32) []string {
	n := min(int(used), len(area))
	if n == 0 {
		return nil
	}
	// One copy of the area, which the arguments are pieces of.
	return strings.Split(strings.TrimSuffix(string(toBytes(area[:n])), "\x00"), "\x00")
}

// cString returns the bytes of a C string up to its terminator, or all of them
// when there is none.
func cString(chars []int8) string {
	n := 0
	for n < len(chars) && chars[n] != 0 {
		n++
	}
	return string(toBytes(chars[:n]))
}

// toBytes reinterprets C chars as bytes. The result is the same memory, and is
// good for as long as chars is.
func toBytes(chars []int8) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(chars))), len(chars)) //nolint:gosec // a C char is a byte, and the length is the same
}
