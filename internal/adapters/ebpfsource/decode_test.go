//go:build linux && (amd64 || arm64)

/*
 * @file decode_test.go
 * @brief Tests and fuzz target of the record decoder. They build records by hand, so they need no kernel.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// testClock is a fixed conversion from boot time to wall-clock time.
var testClock = bootClock{offset: 1_000_000_000_000_000_000}

// testBootNs is the boot-time reading stamped on the records of the tests.
const testBootNs = 123_456_789

// testTime is the wall-clock time testClock gives to testBootNs.
var testTime = time.Unix(0, 1_000_000_000_123_456_789).UTC()

// fill copies the bytes of s into a C character array.
func fill(dst []int8, s string) {
	for i := 0; i < len(s) && i < len(dst); i++ {
		dst[i] = int8(s[i]) //nolint:gosec // reinterpreting a byte as a C char
	}
}

// serialise returns the bytes of a record as the kernel writes them.
func serialise[T any](tb testing.TB, rec T) []byte {
	tb.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &rec); err != nil {
		tb.Fatalf("serialise record: %v", err)
	}
	if want := int(unsafe.Sizeof(rec)); buf.Len() != want {
		tb.Fatalf("serialised %d bytes, want %d", buf.Len(), want)
	}
	return buf.Bytes()
}

// wireHdr returns the header of a record of the given kind.
func wireHdr(kind shellwatchSwEventKind) shellwatchSwEventHdr {
	return shellwatchSwEventHdr{TsNs: testBootNs, Kind: uint32(kind)}
}

// wireTask returns what the kernel would read from a task. Every field holds a
// different value, so that two that were swapped show.
func wireTask(comm string, flags uint32) shellwatchSwTask {
	task := shellwatchSwTask{
		Proc:     shellwatchSwProcKey{Pid: 42, StartNs: 1000},
		Parent:   shellwatchSwProcKey{Pid: 7, StartNs: 500},
		Exe:      shellwatchSwFileId{Dev: 8, Ino: 900},
		Layer:    shellwatchSwFileId{Dev: 11, Ino: 910},
		ExeSize:  125_000,
		ExeOwner: 33,
		ExeMode:  0o104755,
		CgroupId: 77,
		Uid:      1000,
		Euid:     1001,
		MntNs:    4026531841,
		PidNs:    4026531836,
		Flags:    flags,
	}
	fill(task.Comm[:], comm)
	// Standard input is a terminal, standard output is closed and standard
	// error is a connection.
	task.Stdio[0] = wireTerminal()
	task.Stdio[2] = wireSocket(wireTCP4())
	return task
}

// wireTerminal returns what the kernel would read from a pseudo-terminal.
func wireTerminal() shellwatchSwFd {
	return shellwatchSwFd{
		File:    shellwatchSwFileId{Dev: 24, Ino: 6},
		Mode:    0o020620,
		Rdev:    136<<20 | 300,
		FsMagic: 0x1cd1,
		Flags:   0o100002,
	}
}

// wireSocket returns a descriptor holding the given socket.
func wireSocket(sock shellwatchSwSock) shellwatchSwFd {
	return shellwatchSwFd{
		File:    shellwatchSwFileId{Dev: 9, Ino: 5000},
		Mode:    0o140777,
		FsMagic: 0x534f434b,
		Flags:   2,
		Sock:    sock,
	}
}

// wireTCP4 returns an IPv4 TCP connection. The bytes past the four of an
// address are junk.
func wireTCP4() shellwatchSwSock {
	return shellwatchSwSock{
		Family: 2, Type: 1, Protocol: 6, State: 1, Lport: 51000, Rport: 4444,
		Laddr: [16]uint8{10, 0, 0, 5, 0xde, 0xad},
		Raddr: [16]uint8{192, 0, 2, 1, 0xbe, 0xef},
	}
}

// wantTerminal is what wireTerminal should decode to.
func wantTerminal() domain.Descriptor {
	return domain.Descriptor{
		File:    domain.FileID{Dev: 24, Ino: 6},
		Mode:    0o020620,
		Rdev:    136<<20 | 300,
		FSMagic: 0x1cd1,
		Flags:   0o100002,
	}
}

// wantSocket is what wireSocket should decode to, given its socket.
func wantSocket(sock domain.Socket) domain.Descriptor {
	return domain.Descriptor{
		File:    domain.FileID{Dev: 9, Ino: 5000},
		Mode:    0o140777,
		FSMagic: 0x534f434b,
		Flags:   2,
		Sock:    sock,
	}
}

// wantTCP4 is what wireTCP4 should decode to.
func wantTCP4() domain.Socket {
	return domain.Socket{
		Family: domain.AFInet, Type: domain.SockStream, Protocol: 6, State: 1,
		Local:  netip.MustParseAddrPort("10.0.0.5:51000"),
		Remote: netip.MustParseAddrPort("192.0.2.1:4444"),
	}
}

// wantProcess is what wireTask should decode to.
func wantProcess(comm string, kernelThread bool) domain.Process {
	return domain.Process{
		Key:          domain.ProcKey{PID: 42, StartNs: 1000},
		Parent:       domain.ProcKey{PID: 7, StartNs: 500},
		UID:          1000,
		EUID:         1001,
		Comm:         comm,
		Exe:          domain.FileID{Dev: 8, Ino: 900},
		ExeLayer:     domain.FileID{Dev: 11, Ino: 910},
		ExeSize:      125_000,
		ExeOwner:     33,
		ExeMode:      0o104755,
		KernelThread: kernelThread,
		CgroupID:     77,
		MntNS:        4026531841,
		PidNS:        4026531836,
		Stdio:        [domain.StdioFDs]domain.Descriptor{wantTerminal(), {}, wantSocket(wantTCP4())},
	}
}

// wireExec returns an exec record with the given argument area, all of which is
// marked as used.
func wireExec(filename, args string, flags uint32) shellwatchSwExecEvent {
	rec := shellwatchSwExecEvent{
		Hdr:     wireHdr(shellwatchSwEventKindSW_EVENT_EXEC),
		Task:    wireTask("ls", 0),
		Flags:   flags,
		ArgsLen: uint32(len(args)), //nolint:gosec // test arguments are short
	}
	fill(rec.Filename[:], filename)
	fill(rec.Args[:], args)
	return rec
}

// wireImageExec returns an exec record of a file called image.
func wireImageExec(image string) shellwatchSwExecEvent {
	rec := wireExec("/tmp/worker", "worker\x00", 0)
	fill(rec.ExeName[:], image)
	return rec
}

// wireFork returns a fork record.
func wireFork(comm string, flags uint32) shellwatchSwForkEvent {
	return shellwatchSwForkEvent{Hdr: wireHdr(shellwatchSwEventKindSW_EVENT_FORK), Task: wireTask(comm, flags)}
}

// wireExit returns an exit record.
func wireExit(code uint32) shellwatchSwExitEvent {
	return shellwatchSwExitEvent{
		Hdr:      wireHdr(shellwatchSwEventKindSW_EVENT_EXIT),
		Proc:     shellwatchSwProcKey{Pid: 42, StartNs: 1000},
		ExitCode: code,
	}
}

// wireCgroup returns the record of a control group, created or removed
// according to kind.
func wireCgroup(kind shellwatchSwEventKind, path string, flags uint32) shellwatchSwCgroupEvent {
	rec := shellwatchSwCgroupEvent{Hdr: wireHdr(kind), Id: 5150, Flags: flags}
	fill(rec.Path[:], path)
	return rec
}

// wireCred returns a set of credentials with a different number in every
// field, counting from base.
func wireCred(base uint32, flags uint32) shellwatchSwCred {
	wide := uint64(base) << 32
	return shellwatchSwCred{
		Uid: base + 1, Euid: base + 2, Suid: base + 3, Fsuid: base + 4,
		Gid: base + 5, Egid: base + 6, Sgid: base + 7, Fsgid: base + 8,
		CapEffective: wide + 9, CapPermitted: wide + 10, CapInheritable: wide + 11,
		CapBounding: wide + 12, CapAmbient: wide + 13,
		Userns: base + 14, UsernsLevel: base + 15, Flags: flags,
	}
}

// wireProgram returns what the kernel notes down about a program, with a
// different number in every field, counting from base.
func wireProgram(base uint32) shellwatchSwProgram {
	return shellwatchSwProgram{
		File:  shellwatchSwFileId{Ino: 1<<40 + uint64(base) + 1, Dev: base + 2},
		Owner: base + 3, Group: base + 4, Mode: base + 5, RunsAs: base + 6,
		DirOwner: base + 7, DirGroup: base + 8, DirMode: base + 9,
	}
}

// wantProgram is what wireProgram should decode to.
func wantProgram(base uint32) domain.Program {
	return domain.Program{
		File:  domain.FileID{Ino: 1<<40 + uint64(base) + 1, Dev: base + 2},
		Owner: base + 3, Group: base + 4, Mode: base + 5, RunsAs: base + 6,
		DirOwner: base + 7, DirGroup: base + 8, DirMode: base + 9,
	}
}

// wirePath writes the names of a path as the kernel does, from the file towards
// the root, and how many they are.
func wirePath(rec *shellwatchSwPath, names ...string) {
	rec.Names = uint32(len(names)) //nolint:gosec // a handful
	for i, name := range names {
		for j := range len(name) {
			rec.Name[i][j] = int8(name[j]) //nolint:gosec // the bytes of a name, as the kernel holds them
		}
	}
}

// cutCode returns the record of a file of code whose path did not fit.
func cutCode(flags uint32, names ...string) shellwatchSwCodeEvent {
	rec := wireCode(flags, names...)
	rec.Path.Truncated = 1
	return rec
}

// wireCreds returns the record of a change of credentials. The flags are those
// of the event, of the old credentials and of the new ones.
func wireCreds(flags, before, after uint32) shellwatchSwCredsEvent {
	rec := shellwatchSwCredsEvent{
		Hdr:     wireHdr(shellwatchSwEventKindSW_EVENT_CREDS),
		Task:    wireTask("su", 0),
		Before:  wireCred(100, before),
		After:   wireCred(200, after),
		Program: wireProgram(300),
		Flags:   flags,
	}
	wirePath(&rec.Path, "su", "bin", "usr")
	return rec
}

// wireCode returns the record of a file of code, with the names of its path
// from the file towards the root, as the kernel writes them.
func wireCode(flags uint32, names ...string) shellwatchSwCodeEvent {
	rec := shellwatchSwCodeEvent{
		Hdr:   wireHdr(shellwatchSwEventKindSW_EVENT_CODE),
		Task:  wireTask("su", 0),
		File:  shellwatchSwFileId{Ino: 1<<40 + 401, Dev: 402},
		Owner: 403, Group: 410, Mode: 404,
		Giver: wireProgram(500),
		Flags: flags,
	}
	wirePath(&rec.Path, names...)
	return rec
}

// wireRefused returns the record of an execution that was refused.
func wireRefused(flags uint32, filename, name, asker string) shellwatchSwRefusedEvent {
	rec := shellwatchSwRefusedEvent{
		Hdr:   wireHdr(shellwatchSwEventKindSW_EVENT_REFUSED),
		Task:  wireTask("nc", 0),
		File:  shellwatchSwFileId{Ino: 1<<40 + 601, Dev: 602},
		Layer: shellwatchSwFileId{Ino: 603, Dev: 604},
		Size:  1 << 33, Owner: 605, Group: 606, Mode: 0o100755,
		Flags: flags,
	}
	fill(rec.Filename[:], filename)
	fill(rec.Name[:], name)
	fill(rec.Asker[:], asker)
	return rec
}

// wantRefused is the event that wireRefused should decode to.
func wantRefused(filename, name, asker string, truncated, byFile, byAsker bool) domain.Event {
	ev := wantEvent(domain.KindRefused)
	ev.Refused = &domain.Refused{
		Process:   wantProcess("nc", false),
		File:      domain.FileID{Ino: 1<<40 + 601, Dev: 602},
		FileLayer: domain.FileID{Ino: 603, Dev: 604},
		FileSize:  1 << 33, FileOwner: 605, FileGroup: 606, FileMode: 0o100755,
		Filename: filename, FilenameTruncated: truncated,
		Name: name, Asker: asker,
		ByFile: byFile, ByAsker: byAsker,
	}
	return ev
}

// wireAccount returns the record of a change to a file of /etc.
func wireAccount(how, flags uint32, name, other string) shellwatchSwAccountEvent {
	rec := shellwatchSwAccountEvent{
		Hdr:  wireHdr(shellwatchSwEventKindSW_EVENT_ACCOUNT),
		Task: wireTask("vipw", 0),
		How:  how, Flags: flags, Dir: 1, Nlink: 2,
		File:  shellwatchSwFileId{Ino: 1<<40 + 801, Dev: 802},
		Owner: 803, Group: 804, Mode: 0o100640, Size: 1 << 33,
	}
	fill(rec.Name[:], name)
	fill(rec.Other[:], other)
	return rec
}

// wantAccount is the event that wireAccount should decode to. change says
// what the flags meant.
func wantAccount(how domain.AccountHow, name, other string, change func(*domain.AccountChange)) domain.Event {
	ev := wantEvent(domain.KindAccount)
	ev.Account = &domain.AccountChange{
		Process: wantProcess("vipw", false),
		Dir:     domain.DirEtc, Name: name, How: how, Other: other,
		File:  domain.FileID{Ino: 1<<40 + 801, Dev: 802},
		Owner: 803, Group: 804, Mode: 0o100640, Links: 2, Size: 1 << 33,
	}
	change(ev.Account)
	return ev
}

// wireModule returns the record of a module that the kernel took from a file.
func wireModule(flags uint32, names ...string) shellwatchSwModuleEvent {
	rec := shellwatchSwModuleEvent{
		Hdr:    wireHdr(shellwatchSwEventKindSW_EVENT_MODULE),
		Task:   wireTask("insmod", 0),
		Taints: domain.TaintOutOfTree | 1<<40,
		Flags:  flags,
		Owner:  701, Group: 702, Mode: 0o100644,
		DirOwner: 703, DirGroup: 704, DirMode: 0o041777,
		File: shellwatchSwFileId{Ino: 1<<40 + 705, Dev: 706},
	}
	fill(rec.Name[:], "lab")
	fill(rec.Release[:], "6.12.0-lab")
	wirePath(&rec.Path, names...)
	return rec
}

// wantModule is the event that wireModule should decode to when the module
// came from a file. change says what else the flags meant.
func wantModule(path string, change func(*domain.Module)) domain.Event {
	ev := wantEvent(domain.KindModule)
	ev.Module = &domain.Module{
		Process: wantProcess("insmod", false),
		Name:    "lab", Release: "6.12.0-lab", Taints: domain.TaintOutOfTree | 1<<40,
		FromFile: true, File: domain.FileID{Ino: 1<<40 + 705, Dev: 706},
		Owner: 701, Group: 702, Mode: 0o100644,
		DirOwner: 703, DirGroup: 704, DirMode: 0o041777,
		Path: path,
	}
	change(ev.Module)
	return ev
}

// wantLooseModule is the event that wireModule should decode to when the
// module did not come from a file: nothing of the file is taken over.
func wantLooseModule(fromMemory bool) domain.Event {
	ev := wantEvent(domain.KindModule)
	ev.Module = &domain.Module{
		Process: wantProcess("insmod", false),
		Name:    "lab", Release: "6.12.0-lab", Taints: domain.TaintOutOfTree | 1<<40, FromMemory: fromMemory,
	}
	return ev
}

// wireBPF returns the record of a BPF program that the kernel took.
func wireBPF(name, attachTo string) shellwatchSwBpfEvent {
	rec := shellwatchSwBpfEvent{
		Hdr:  wireHdr(shellwatchSwEventKindSW_EVENT_BPF),
		Task: wireTask("loader", 0),
		Id:   801, Type: domain.BPFTracing, AttachType: 24, Insns: 802,
	}
	fill(rec.Name[:], name)
	fill(rec.AttachTo[:], attachTo)
	return rec
}

// wantBPF is the event that wireBPF should decode to.
func wantBPF(name, attachTo string) domain.Event {
	ev := wantEvent(domain.KindBPF)
	ev.BPF = &domain.BPFProgram{
		Process: wantProcess("loader", false),
		ID:      801, Type: domain.BPFTracing, AttachType: 24, Insns: 802, Name: name, AttachTo: attachTo,
	}
	return ev
}

// wireSnapshot returns a record of the task iterator.
func wireSnapshot(comm string, flags uint32) shellwatchSwSnapshotRecord {
	return shellwatchSwSnapshotRecord{TsNs: testBootNs, Task: wireTask(comm, flags)}
}

// wantEvent returns an event of a kind without its payload.
func wantEvent(kind domain.Kind) domain.Event {
	return domain.Event{Kind: kind, BootNs: testBootNs, Time: testTime}
}

// wantExec is the event that wireExec should decode to.
func wantExec(filename string, args []string, filenameCut, argsCut bool) domain.Event {
	ev := wantEvent(domain.KindExec)
	ev.Exec = &domain.Exec{
		Process:           wantProcess("ls", false),
		Filename:          filename,
		FilenameTruncated: filenameCut,
		Args:              args,
		ArgsTruncated:     argsCut,
	}
	return ev
}

// wantImageExec is the event that wireImageExec should decode to.
func wantImageExec(image string) domain.Event {
	ev := wantExec("/tmp/worker", []string{"worker"}, false, false)
	ev.Exec.ExeName = image
	return ev
}

// wantFork is the event that wireFork should decode to.
func wantFork(comm string, kernelThread bool) domain.Event {
	ev := wantEvent(domain.KindFork)
	ev.Fork = &domain.Fork{Process: wantProcess(comm, kernelThread)}
	return ev
}

// wantExit is the event that wireExit should decode to.
func wantExit(code uint32) domain.Event {
	ev := wantEvent(domain.KindExit)
	ev.Exit = &domain.Exit{Proc: domain.ProcKey{PID: 42, StartNs: 1000}, Code: code}
	return ev
}

// wantCgroup is the event of a control group that was created.
func wantCgroup(path string, truncated bool) domain.Event {
	ev := wantEvent(domain.KindCgroup)
	ev.Cgroup = &domain.Cgroup{ID: 5150, Path: path, PathTruncated: truncated}
	return ev
}

// wantCgroupGone is the event of a control group that was removed.
func wantCgroupGone() domain.Event {
	ev := wantEvent(domain.KindCgroupGone)
	ev.CgroupGone = &domain.CgroupGone{ID: 5150}
	return ev
}

// wantCred is what wireCred should decode to.
func wantCred(base uint32, mapsRoot bool) domain.Cred {
	wide := domain.CapSet(base) << 32
	return domain.Cred{
		UID: base + 1, EUID: base + 2, SUID: base + 3, FSUID: base + 4,
		GID: base + 5, EGID: base + 6, SGID: base + 7, FSGID: base + 8,
		Effective: wide + 9, Permitted: wide + 10, Inheritable: wide + 11,
		Bounding: wide + 12, Ambient: wide + 13,
		UserNS: base + 14, UserNSLevel: base + 15, MapsRoot: mapsRoot,
	}
}

// wantCreds is the event that wireCreds should decode to.
func wantCreds(inExec, oldMapsRoot, newMapsRoot bool) domain.Event {
	ev := wantEvent(domain.KindCreds)
	ev.Creds = &domain.Creds{
		Process:     wantProcess("su", false),
		Old:         wantCred(100, oldMapsRoot),
		New:         wantCred(200, newMapsRoot),
		InExec:      inExec,
		Program:     wantProgram(300),
		ProgramPath: "/usr/bin/su",
	}
	return ev
}

// wantUnknownProgram is wantCreds for an execution whose program the kernel
// could not note down.
func wantUnknownProgram(inExec bool) domain.Event {
	ev := wantCreds(inExec, false, false)
	ev.Creds.ProgramUnknown = true
	return ev
}

// wantFound is wantCreds with what says that nobody installed the new
// credentials.
func wantFound(found, inPlace bool) domain.Event {
	ev := wantCreds(false, false, false)
	ev.Creds.Found, ev.Creds.InPlace = found, inPlace
	return ev
}

// wantCode is the event that wireCode should decode to.
func wantCode(path string, truncated, inExec bool) domain.Event {
	ev := wantEvent(domain.KindCode)
	ev.Code = &domain.Code{
		Process: wantProcess("su", false),
		File:    domain.FileID{Ino: 1<<40 + 401, Dev: 402},
		Owner:   403, Group: 410, Mode: 404,
		Path: path, PathTruncated: truncated,
		Giver:  wantProgram(500),
		InExec: inExec,
	}
	return ev
}

// ringRecords returns one valid record of every kind that comes through the
// ring, by name.
func ringRecords(tb testing.TB) map[string][]byte {
	tb.Helper()
	return map[string][]byte{
		"exec":  serialise(tb, wireExec("/bin/ls", "ls\x00-l\x00", 0)),
		"fork":  serialise(tb, wireFork("sh", 0)),
		"exit":  serialise(tb, wireExit(1<<8)),
		"mkdir": serialise(tb, wireCgroup(shellwatchSwEventKindSW_EVENT_CGROUP_MKDIR, "/a/b", 0)),
		"rmdir": serialise(tb, wireCgroup(shellwatchSwEventKindSW_EVENT_CGROUP_RMDIR, "/a/b", 0)),
		"creds": serialise(tb, wireCreds(credsInExec, credMapsRoot, credMapsRoot)),
		"code":  serialise(tb, wireCode(codeInExec, "evil.so", "tmp")),
		// A file that the kernel starts by itself.
		"helper":  serialise(tb, cutCode(codeHelper, "evil", "tmp")),
		"refused": serialise(tb, wireRefused(refusedFile|refusedAsker, "/bin/sh", "dash", "bash")),
		"module":  serialise(tb, wireModule(moduleFromFile|moduleKept, "lab.ko", "extra")),
		"bpf":     serialise(tb, wireBPF("hide", "filldir64")),
		"account": serialise(tb, wireAccount(4, accountOtherHere, "passwd", "passwd+")),
	}
}

func TestDecode(t *testing.T) {
	const mkdir, rmdir = shellwatchSwEventKindSW_EVENT_CGROUP_MKDIR, shellwatchSwEventKindSW_EVENT_CGROUP_RMDIR
	fullComm := strings.Repeat("c", 16)
	fullName := "/" + strings.Repeat("f", 255)
	fullPath := "/" + strings.Repeat("p", 255)
	high := "/tmp/\x80\xfe\xff\xc3\xa9"
	args := []string{"ls", "-l"}
	exec := func(flags uint32) []byte { return serialise(t, wireExec("/bin/ls", "ls\x00-l\x00", flags)) }
	image := func(name string) []byte { return serialise(t, wireImageExec(name)) }
	// fullImage fills the field of the name, leaving no room for a terminator.
	fullImage := strings.Repeat("n", 64)
	byKernel := wantExec("/bin/ls", args, false, false)
	byKernel.Exec.Helper = true
	// What the kernel side says about the file of the image.
	located := func(change func(*domain.Exec)) domain.Event {
		ev := wantExec("/bin/ls", args, false, false)
		change(ev.Exec)
		return ev
	}
	removed := located(func(x *domain.Exec) { x.Nameless = true })
	inMemory := located(func(x *domain.Exec) { x.Nameless, x.Anonymous = true, true })
	inDirectory := located(func(x *domain.Exec) { x.ExeFS, x.DirOwner, x.DirMode = 0x01021994, 1000, 0o41777 })
	where := wireExec("/bin/ls", "ls\x00-l\x00", 0)
	where.ExeFs, where.DirOwner, where.DirMode = 0x01021994, 1000, 0o41777
	placed := serialise(t, where)

	tests := []struct {
		name string
		raw  []byte
		want domain.Event
	}{
		{name: "exec", raw: exec(0), want: wantExec("/bin/ls", args, false, false)},
		{name: "exec with a cut filename", raw: exec(execFilenameTruncated), want: wantExec("/bin/ls", args, true, false)},
		{name: "exec with cut arguments", raw: exec(execArgsTruncated), want: wantExec("/bin/ls", args, false, true)},
		{
			name: "exec with both cut",
			raw:  exec(execFilenameTruncated | execArgsTruncated),
			want: wantExec("/bin/ls", args, true, true),
		},
		{name: "exec by the kernel itself", raw: exec(execHelper), want: byKernel},
		{
			name: "exec with unrelated flag bits",
			raw:  exec(^uint32(execFilenameTruncated | execArgsTruncated | execHelper | execNoName | execNoDir)),
			want: wantExec("/bin/ls", args, false, false),
		},
		{name: "exec of a file that was removed", raw: exec(execNoName), want: removed},
		{name: "exec of a file that is only in memory", raw: exec(execNoName | execNoDir), want: inMemory},
		{name: "exec with the directory of its image", raw: placed, want: inDirectory},
		{name: "exec with the name of its image", raw: image("bash"), want: wantImageExec("bash")},
		{name: "exec with an image name without terminator", raw: image(fullImage), want: wantImageExec(fullImage)},
		{name: "exec with junk after the image name", raw: image("sh\x00junk"), want: wantImageExec("sh")},
		{name: "exec with an image name of high bytes", raw: image("\xff\x80"), want: wantImageExec("\xff\x80")},
		{name: "exec with empty strings", raw: serialise(t, wireExec("", "", 0)), want: wantExec("", nil, false, false)},
		{
			name: "exec with a filename without terminator",
			raw:  serialise(t, wireExec(fullName, "", 0)),
			want: wantExec(fullName, nil, false, false),
		},
		{
			name: "exec with bytes above 0x7f",
			raw:  serialise(t, wireExec(high, high+"\x00", 0)),
			want: wantExec(high, []string{high}, false, false),
		},
		{
			name: "exec with junk after the terminator",
			raw:  serialise(t, wireExec("/bin/ls\x00junk", "", 0)),
			want: wantExec("/bin/ls", nil, false, false),
		},
		{
			name: "record with trailing bytes",
			raw:  append(exec(0), 1, 2, 3, 4, 5, 6, 7, 8),
			want: wantExec("/bin/ls", args, false, false),
		},
		{name: "fork", raw: serialise(t, wireFork("sh", 0)), want: wantFork("sh", false)},
		{name: "fork of a kernel thread", raw: serialise(t, wireFork("kworker", taskKernelThread)), want: wantFork("kworker", true)},
		{
			name: "fork with unrelated flag bits",
			raw:  serialise(t, wireFork("sh", ^uint32(taskKernelThread))),
			want: wantFork("sh", false),
		},
		{name: "fork with a name without terminator", raw: serialise(t, wireFork(fullComm, 0)), want: wantFork(fullComm, false)},
		{name: "fork with a name of high bytes", raw: serialise(t, wireFork("\xff\x80", 0)), want: wantFork("\xff\x80", false)},
		{name: "fork with junk after the name", raw: serialise(t, wireFork("sh\x00junk", 0)), want: wantFork("sh", false)},
		{name: "exit", raw: serialise(t, wireExit(3<<8|9)), want: wantExit(3<<8 | 9)},
		{name: "mkdir", raw: serialise(t, wireCgroup(mkdir, "/a/b", 0)), want: wantCgroup("/a/b", false)},
		{
			name: "mkdir with a cut path",
			raw:  serialise(t, wireCgroup(mkdir, fullPath, cgroupPathTruncated)),
			want: wantCgroup(fullPath, true),
		},
		{
			name: "mkdir with unrelated flag bits",
			raw:  serialise(t, wireCgroup(mkdir, "/a", ^uint32(cgroupPathTruncated))),
			want: wantCgroup("/a", false),
		},
		{name: "rmdir", raw: serialise(t, wireCgroup(rmdir, "/a/b", cgroupPathTruncated)), want: wantCgroupGone()},
		{
			name: "refused for the file", raw: serialise(t, wireRefused(refusedFile, "/bin/sh", "dash", "nc")),
			want: wantRefused("/bin/sh", "dash", "nc", false, true, false),
		},
		{
			name: "refused for who asked", raw: serialise(t, wireRefused(refusedAsker, "./id", "id", "bash")),
			want: wantRefused("./id", "id", "bash", false, false, true),
		},
		{
			name: "refused for both with a cut filename",
			raw:  serialise(t, wireRefused(refusedFile|refusedAsker|refusedTruncated, fullName, "sh", "sh")),
			want: wantRefused(fullName, "sh", "sh", true, true, true),
		},
		{
			name: "refused with names without terminator", raw: serialise(t, wireRefused(refusedFile, "", fullImage, fullImage)),
			want: wantRefused("", fullImage, fullImage, false, true, false),
		},
		{
			name: "refused with unrelated flag bits",
			raw:  serialise(t, wireRefused(^uint32(refusedFile|refusedAsker|refusedTruncated), "/bin/sh", "sh\x00junk", "nc")),
			want: wantRefused("/bin/sh", "sh", "nc", false, false, false),
		},
		{
			name: "a file that was given a name", raw: serialise(t, wireAccount(4, accountOtherHere, "passwd", "passwd+")),
			want: wantAccount(domain.AccountRenamed, "passwd", "passwd+", func(c *domain.AccountChange) { c.OtherHere = true }),
		},
		{
			name: "a file that was made and opened only to write",
			raw:  serialise(t, wireAccount(1, accountCreated|accountWriteOnly, "shadow", "")),
			want: wantAccount(domain.AccountOpened, "shadow", "", func(c *domain.AccountChange) { c.Created, c.WriteOnly = true, true }),
		},
		{
			name: "a file that was mapped, with names that were cut",
			raw:  serialise(t, wireAccount(2, accountMapped|accountNameTruncated|accountOtherTruncated, high[1:], "o")),
			want: wantAccount(domain.AccountWritten, high[1:], "o", func(c *domain.AccountChange) {
				c.Mapped, c.NameTruncated, c.OtherTruncated = true, true, true
			}),
		},
		{
			name: "a change in a way that this sensor does not know", raw: serialise(t, wireAccount(99, 1<<31, "group", "")),
			want: wantAccount(99, "group", "", func(*domain.AccountChange) {}),
		},
		{
			name: "module from a file", raw: serialise(t, wireModule(moduleFromFile, "lab.ko", "x", "tmp")),
			want: wantModule("/tmp/x/lab.ko", func(*domain.Module) {}),
		},
		{
			name: "module kept with those of the kernel, which checked its signature",
			raw:  serialise(t, wireModule(moduleFromFile|moduleKept|moduleSigChecked|moduleSigned, "lab.ko")),
			want: wantModule("/lab.ko", func(m *domain.Module) { m.Kept, m.SigChecked, m.Signed = true, true, true }),
		},
		{
			name: "module from a file in memory", raw: serialise(t, wireModule(moduleFromFile|moduleNoName|moduleNoDir|moduleSigChecked)),
			want: wantModule("", func(m *domain.Module) { m.Nameless, m.Anonymous, m.SigChecked = true, true, true }),
		},
		{
			name: "module from a file and from memory: the file is what the kernel read last",
			raw:  serialise(t, wireModule(moduleFromFile|moduleFromMemory, "lab.ko")),
			want: wantModule("/lab.ko", func(*domain.Module) {}),
		},
		{name: "module from memory", raw: serialise(t, wireModule(moduleFromMemory|moduleKept|moduleNoName, "junk")), want: wantLooseModule(true)},
		{name: "module from nobody knows where", raw: serialise(t, wireModule(moduleKept|moduleNoDir, "junk")), want: wantLooseModule(false)},
		{
			name: "module with unrelated flag bits",
			raw:  serialise(t, wireModule(^uint32(moduleFromFile|moduleFromMemory|moduleNoName|moduleNoDir|moduleKept|moduleSigChecked|moduleSigned), "junk")),
			want: wantLooseModule(false),
		},
		{name: "bpf program", raw: serialise(t, wireBPF("hide", "filldir64")), want: wantBPF("hide", "filldir64")},
		{name: "bpf program for no function, with no name", raw: serialise(t, wireBPF("", "")), want: wantBPF("", "")},
		{
			name: "bpf program with names without terminator",
			raw:  serialise(t, wireBPF(strings.Repeat("n", 16), strings.Repeat("f", 64))),
			want: wantBPF(strings.Repeat("n", 16), strings.Repeat("f", 64)),
		},
		{name: "code", raw: serialise(t, wireCode(0, "evil.so", "lib", "tmp")), want: wantCode("/tmp/lib/evil.so", false, false)},
		{name: "code of a file in the root", raw: serialise(t, wireCode(0, "evil")), want: wantCode("/evil", false, false)},
		{name: "code with no names", raw: serialise(t, wireCode(0)), want: wantCode("", false, false)},
		{
			name: "code with an empty name between two", raw: serialise(t, wireCode(0, "evil", "", "tmp")),
			want: wantCode("/tmp/evil", false, false),
		},
		{
			name: "code with every name used", raw: serialise(t, wireCode(0, "h", "g", "f", "e", "d", "c", "b", "a")),
			want: wantCode("/a/b/c/d/e/f/g/h", false, false),
		},
		{
			name: "code with a name that fills its place",
			raw:  serialise(t, wireCode(0, strings.Repeat("n", 64))), want: wantCode("/"+strings.Repeat("n", 64), false, false),
		},
		{
			name: "code with a path that was cut", raw: serialise(t, cutCode(0, "evil.so", "lib")),
			want: wantCode("lib/evil.so", true, false),
		},
		{name: "code with a cut path and no names", raw: serialise(t, cutCode(0)), want: wantCode("", true, false)},
		{name: "code of an execution", raw: serialise(t, wireCode(codeInExec, "su")), want: wantCode("/su", false, true)},
		{
			name: "code of a file that is being executed", raw: serialise(t, wireCode(codeExecuted, "su")),
			want: func() domain.Event {
				ev := wantCode("/su", false, false)
				ev.Code.Executed = true
				return ev
			}(),
		},
		{
			name: "code that the kernel started by itself", raw: serialise(t, wireCode(codeHelper, "su")),
			want: func() domain.Event {
				ev := wantCode("/su", false, false)
				ev.Code.Helper = true
				return ev
			}(),
		},
		{
			name: "creds with a program path that was cut",
			raw: func() []byte {
				rec := wireCreds(0, 0, 0)
				rec.Path.Truncated = 7 // anything but zero
				return serialise(t, rec)
			}(),
			want: func() domain.Event {
				ev := wantCreds(false, false, false)
				ev.Creds.ProgramPath, ev.Creds.ProgramPathTruncated = "usr/bin/su", true
				return ev
			}(),
		},
		{
			name: "creds with no program path",
			raw: func() []byte {
				rec := wireCreds(0, 0, 0)
				rec.Path = shellwatchSwPath{}
				return serialise(t, rec)
			}(),
			want: func() domain.Event {
				ev := wantCreds(false, false, false)
				ev.Creds.ProgramPath = ""
				return ev
			}(),
		},
		{
			// The names are what is in their places, whatever the count says.
			name: "code with a count of names that does not match",
			raw: func() []byte {
				rec := wireCode(0, "su", "bin")
				rec.Path.Names = 0
				return serialise(t, rec)
			}(),
			want: wantCode("/bin/su", false, false),
		},
		{
			name: "code with unrelated flag bits",
			raw:  serialise(t, wireCode(^uint32(codeInExec|codeExecuted|codeHelper), "su")), want: wantCode("/su", false, false),
		},
		{
			name: "code record with bytes after it",
			raw:  append(serialise(t, wireCode(0, "su")), 0xff, 0xff), want: wantCode("/su", false, false),
		},
		{name: "creds", raw: serialise(t, wireCreds(0, 0, 0)), want: wantCreds(false, false, false)},
		{
			name: "creds of an execution",
			raw:  serialise(t, wireCreds(credsInExec, 0, 0)), want: wantCreds(true, false, false),
		},
		{
			name: "creds of an execution of an unknown program",
			raw:  serialise(t, wireCreds(credsInExec|credsProgramUnknown, 0, 0)), want: wantUnknownProgram(true),
		},
		{
			name: "creds with the program unknown alone",
			raw:  serialise(t, wireCreds(credsProgramUnknown, 0, 0)), want: wantUnknownProgram(false),
		},
		{name: "creds found replaced", raw: serialise(t, wireCreds(credsFound, 0, 0)), want: wantFound(true, false)},
		{
			name: "creds found written over",
			raw:  serialise(t, wireCreds(credsFound|credsInPlace, 0, 0)), want: wantFound(true, true),
		},
		{
			name: "creds found that an execution prepared",
			raw:  serialise(t, wireCreds(credsFound|credsInExec, 0, 0)),
			want: func() domain.Event {
				ev := wantCreds(true, false, false)
				ev.Creds.Found = true
				return ev
			}(),
		},
		{name: "creds with the in place flag alone", raw: serialise(t, wireCreds(credsInPlace, 0, 0)), want: wantFound(false, true)},
		{
			name: "creds with root mapped before",
			raw:  serialise(t, wireCreds(0, credMapsRoot, 0)), want: wantCreds(false, true, false),
		},
		{
			name: "creds with root mapped after",
			raw:  serialise(t, wireCreds(0, 0, credMapsRoot)), want: wantCreds(false, false, true),
		},
		{
			name: "creds with unrelated flag bits",
			raw: serialise(t, wireCreds(^uint32(credsInExec|credsProgramUnknown|credsFound|credsInPlace),
				^uint32(credMapsRoot), ^uint32(credMapsRoot))),
			want: wantCreds(false, false, false),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decode(tt.raw, testClock)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("event = %s\nwant    %s", dump(got), dump(tt.want))
			}
		})
	}
}

// dump spells an event out with the payload it points to.
func dump(ev domain.Event) string {
	out, err := json.Marshal(ev)
	if err != nil {
		return err.Error()
	}
	return string(out)
}

func TestDecodeRejects(t *testing.T) {
	records := ringRecords(t)
	for name, raw := range records {
		t.Run(name+" one byte short", func(t *testing.T) {
			if ev, err := decode(raw[:len(raw)-1], testClock); !errors.Is(err, errShortRecord) {
				t.Errorf("event = %+v, error = %v, want errShortRecord", ev, err)
			}
		})
		t.Run(name+" header only", func(t *testing.T) {
			if ev, err := decode(raw[:hdrSize], testClock); !errors.Is(err, errShortRecord) {
				t.Errorf("event = %+v, error = %v, want errShortRecord", ev, err)
			}
		})
	}

	valid := records["exec"]
	unknown := func(kind uint32) []byte {
		raw := bytes.Clone(valid)
		binary.LittleEndian.PutUint32(raw[kindOffset:], kind)
		return raw
	}
	tests := []struct {
		name  string
		raw   []byte
		short bool
		text  string
	}{
		{name: "nil", raw: nil, short: true},
		{name: "one byte less than a header", raw: valid[:hdrSize-1], short: true},
		{name: "kind none", raw: unknown(0), text: "unknown record kind 0"},
		{
			name: "kind past the last one",
			raw:  unknown(uint32(shellwatchSwEventKindSW_EVENT_KIND_MAX)),
			text: "unknown record kind 12",
		},
		{name: "huge kind", raw: unknown(^uint32(0)), text: "unknown record kind 4294967295"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := decode(tt.raw, testClock)
			if err == nil {
				t.Fatalf("decode accepted the record: %+v", ev)
			}
			if tt.short && !errors.Is(err, errShortRecord) {
				t.Errorf("error = %v, want errShortRecord", err)
			}
			if !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error = %v, want it to contain %q", err, tt.text)
			}
		})
	}
}

// Every kind the kernel can write must have a domain counterpart, or its losses
// would go uncounted.
func TestEveryWireKindIsMapped(t *testing.T) {
	for wire := shellwatchSwEventKindSW_EVENT_NONE + 1; wire < shellwatchSwEventKindSW_EVENT_KIND_MAX; wire++ {
		if _, ok := wireKinds[wire]; !ok {
			t.Errorf("wire kind %d has no domain kind", wire)
		}
	}
}

// sameAsFieldByField checks that read fills a record of type T with what
// reading it one field after another gives, from bytes that mean nothing.
func sameAsFieldByField[T any](t *testing.T, fill *rand.ChaCha8) {
	t.Helper()
	var got, want T
	size := int(unsafe.Sizeof(want))
	if fields := binary.Size(&want); fields != size {
		t.Errorf("%T: its fields take %d bytes and the record %d: there is padding with no name", want, fields, size)
		return
	}
	// More bytes than the record, as when a bigger one is in the ring.
	raw := make([]byte, size+8)
	_, _ = fill.Read(raw)
	if err := read(raw, &got); err != nil {
		t.Errorf("%T: %v", want, err)
		return
	}
	if err := binary.Read(bytes.NewReader(raw[:size]), binary.LittleEndian, &want); err != nil {
		t.Fatalf("%T: read field by field: %v", want, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%T: read gave\n%+v\nand field by field\n%+v", want, got, want)
	}
	if err := read(raw[:size-1], &got); !errors.Is(err, errShortRecord) {
		t.Errorf("%T: one byte short: error = %v, want errShortRecord", want, err)
	}
}

// TestReadIsTheSameAsFieldByField checks, for every record that the kernel
// side writes, that taking its bytes as they are gives what reading each field
// in little-endian order gives. That holds while no record has padding that the
// generated struct does not name, and on the architectures this is built for.
func TestReadIsTheSameAsFieldByField(t *testing.T) {
	fill := rand.NewChaCha8([32]byte{1})
	for range 8 {
		sameAsFieldByField[shellwatchSwExecEvent](t, fill)
		sameAsFieldByField[shellwatchSwForkEvent](t, fill)
		sameAsFieldByField[shellwatchSwExitEvent](t, fill)
		sameAsFieldByField[shellwatchSwCgroupEvent](t, fill)
		sameAsFieldByField[shellwatchSwCredsEvent](t, fill)
		sameAsFieldByField[shellwatchSwCodeEvent](t, fill)
		sameAsFieldByField[shellwatchSwRefusedEvent](t, fill)
		sameAsFieldByField[shellwatchSwModuleEvent](t, fill)
		sameAsFieldByField[shellwatchSwBpfEvent](t, fill)
		sameAsFieldByField[shellwatchSwAccountEvent](t, fill)
		sameAsFieldByField[shellwatchSwSnapshotRecord](t, fill)
		sameAsFieldByField[shellwatchSwHolding](t, fill)
	}
}

func TestArgv(t *testing.T) {
	const size = 8
	tests := []struct {
		name string
		area string
		used uint32
		want []string
	}{
		{name: "no arguments", used: 0},
		{name: "nothing used of a full area", area: "abc\x00", used: 0},
		{name: "one empty argument", area: "\x00", used: 1, want: []string{""}},
		{name: "two empty arguments", area: "\x00\x00", used: 2, want: []string{"", ""}},
		{name: "empty argument in the middle", area: "a\x00\x00b\x00", used: 5, want: []string{"a", "", "b"}},
		{name: "empty last argument", area: "a\x00\x00", used: 3, want: []string{"a", ""}},
		{name: "last argument without terminator", area: "a\x00bcd", used: 5, want: []string{"a", "bcd"}},
		{name: "bytes past the used ones are ignored", area: "a\x00junk\x00", used: 2, want: []string{"a"}},
		{name: "more used than the area holds", area: "abc\x00defg", used: 100, want: []string{"abc", "defg"}},
		{name: "largest count", area: "abc\x00", used: ^uint32(0), want: []string{"abc", "", "", "", ""}},
		{name: "not UTF-8", area: "\xff\xfe\x00\x80\x00", used: 5, want: []string{"\xff\xfe", "\x80"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			area := make([]int8, size)
			fill(area, tt.area)
			if got := argv(area, tt.used); !slices.Equal(got, tt.want) || (got == nil) != (tt.want == nil) {
				t.Errorf("argv(%q, %d) = %q, want %q", tt.area, tt.used, got, tt.want)
			}
		})
	}
}

func TestCString(t *testing.T) {
	tests := []struct {
		name string
		in   string
		size int
		want string
	}{
		{name: "no room", size: 0, want: ""},
		{name: "empty", size: 4, want: ""},
		{name: "terminated", in: "ab", size: 4, want: "ab"},
		{name: "stops at the first terminator", in: "a\x00b", size: 4, want: "a"},
		{name: "without terminator", in: "abcd", size: 4, want: "abcd"},
		{name: "high bytes", in: "\xff\x80", size: 4, want: "\xff\x80"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chars := make([]int8, tt.size)
			fill(chars, tt.in)
			if got := cString(chars); got != tt.want {
				t.Errorf("cString(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestDecodeSnapshot(t *testing.T) {
	for _, tt := range []struct {
		name         string
		flags        uint32
		kernelThread bool
	}{
		{name: "process"},
		{name: "kernel thread", flags: taskKernelThread, kernelThread: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeSnapshot(serialise(t, wireSnapshot("init", tt.flags)), testClock)
			if err != nil {
				t.Fatalf("decodeSnapshot: %v", err)
			}
			want := wantEvent(domain.KindSnapshot)
			want.Snapshot = &domain.Snapshot{Process: wantProcess("init", tt.kernelThread)}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("event = %s\nwant    %s", dump(got), dump(want))
			}
		})
	}
}

func TestDecodeSnapshotRejectsAShortRecord(t *testing.T) {
	raw := serialise(t, wireSnapshot("init", 0))
	if len(raw) != snapshotSize {
		t.Fatalf("record is %d bytes, want %d", len(raw), snapshotSize)
	}
	for _, short := range [][]byte{nil, raw[:hdrSize], raw[:snapshotSize-1]} {
		if ev, err := decodeSnapshot(short, testClock); !errors.Is(err, errShortRecord) {
			t.Errorf("%d bytes: event = %+v, error = %v, want errShortRecord", len(short), ev, err)
		}
	}
}

func TestDecodeDescriptors(t *testing.T) {
	junk := [16]uint8{0xff, 0xfe, 0x1b, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	v6 := netip.MustParseAddr("2001:db8::1").As16()
	loopback := netip.IPv6Loopback().As16()

	tests := []struct {
		name string
		wire shellwatchSwFd
		want domain.Descriptor
	}{
		{name: "closed"},
		{
			name: "regular file",
			wire: shellwatchSwFd{
				File: shellwatchSwFileId{Dev: 8, Ino: ^uint64(0)}, Mode: 0o100644, FsMagic: 0xef53, Flags: 0o2001,
			},
			want: domain.Descriptor{
				File: domain.FileID{Dev: 8, Ino: ^uint64(0)}, Mode: 0o100644, FSMagic: 0xef53, Flags: 0o2001,
			},
		},
		{name: "character device", wire: wireTerminal(), want: wantTerminal()},
		{
			name: "pipe",
			wire: shellwatchSwFd{File: shellwatchSwFileId{Dev: 13, Ino: 70}, Mode: 0o010600, FsMagic: 0x50495045, Flags: 1},
			want: domain.Descriptor{File: domain.FileID{Dev: 13, Ino: 70}, Mode: 0o010600, FSMagic: 0x50495045, Flags: 1},
		},
		{name: "IPv4 TCP socket", wire: wireSocket(wireTCP4()), want: wantSocket(wantTCP4())},
		{
			name: "IPv6 socket",
			wire: wireSocket(shellwatchSwSock{
				Family: 10, Type: 2, Protocol: 17, State: 7, Lport: 53, Rport: 65535, Laddr: v6, Raddr: loopback,
			}),
			want: wantSocket(domain.Socket{
				Family: domain.AFInet6, Type: domain.SockDgram, Protocol: 17, State: 7,
				Local:  netip.MustParseAddrPort("[2001:db8::1]:53"),
				Remote: netip.MustParseAddrPort("[::1]:65535"),
			}),
		},
		// The ports arrive in host byte order and are not swapped.
		{
			name: "ports are taken as they are",
			wire: wireSocket(shellwatchSwSock{Family: 2, Lport: 0x1234, Rport: 0x0100}),
			want: wantSocket(domain.Socket{
				Family: domain.AFInet,
				Local:  netip.MustParseAddrPort("0.0.0.0:4660"),
				Remote: netip.MustParseAddrPort("0.0.0.0:256"),
			}),
		},
		{
			name: "local socket with junk for addresses",
			wire: wireSocket(shellwatchSwSock{
				Family: 1, Type: 1, State: 1, Lport: 7, Rport: 8, Laddr: junk, Raddr: junk,
			}),
			want: wantSocket(domain.Socket{Family: domain.AFUnix, Type: domain.SockStream, State: 1}),
		},
	}
	decoders := []struct {
		name    string
		process func(t *testing.T, task shellwatchSwTask) domain.Process
	}{
		{name: "exec", process: func(t *testing.T, task shellwatchSwTask) domain.Process {
			t.Helper()
			rec := wireExec("/bin/ls", "", 0)
			rec.Task = task
			ev, err := decode(serialise(t, rec), testClock)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			return ev.Exec.Process
		}},
		{name: "fork", process: func(t *testing.T, task shellwatchSwTask) domain.Process {
			t.Helper()
			rec := wireFork("sh", 0)
			rec.Task = task
			ev, err := decode(serialise(t, rec), testClock)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			return ev.Fork.Process
		}},
		{name: "snapshot", process: func(t *testing.T, task shellwatchSwTask) domain.Process {
			t.Helper()
			rec := wireSnapshot("sh", 0)
			rec.Task = task
			ev, err := decodeSnapshot(serialise(t, rec), testClock)
			if err != nil {
				t.Fatalf("decodeSnapshot: %v", err)
			}
			return ev.Snapshot.Process
		}},
	}
	for _, tt := range tests {
		for _, dec := range decoders {
			t.Run(tt.name+" in a "+dec.name+" record", func(t *testing.T) {
				// In every position in turn, the other two closed.
				for fd := range domain.StdioFDs {
					task := wireTask("sh", 0)
					task.Stdio = [3]shellwatchSwFd{}
					task.Stdio[fd] = tt.wire
					var want [domain.StdioFDs]domain.Descriptor
					want[fd] = tt.want
					if got := dec.process(t, task).Stdio; got != want {
						t.Errorf("descriptor %d: stdio = %+v, want %+v", fd, got, want)
					}
				}
			})
		}
	}
}

func TestBootClockWall(t *testing.T) {
	tests := []struct {
		name   string
		offset int64
		bootNs uint64
		want   time.Time
	}{
		{name: "zero", want: time.Unix(0, 0).UTC()},
		{name: "offset only", offset: 5_000_000_000, want: time.Unix(5, 0).UTC()},
		{name: "offset plus reading", offset: 5_000_000_000, bootNs: 1_500_000_000, want: time.Unix(6, 500_000_000).UTC()},
		{name: "negative offset", offset: -1_000_000_000, bootNs: 3_000_000_000, want: time.Unix(2, 0).UTC()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bootClock{offset: tt.offset}.wall(tt.bootNs)
			if !got.Equal(tt.want) || got.Location() != time.UTC {
				t.Errorf("wall(%d) = %v, want %v", tt.bootNs, got, tt.want)
			}
		})
	}
}

func TestNewBootClockFollowsTheWallClock(t *testing.T) {
	clock, err := newBootClock()
	if err != nil {
		t.Fatalf("newBootClock: %v", err)
	}
	now, err := bootNow()
	if err != nil {
		t.Fatalf("bootNow: %v", err)
	}
	if drift := time.Since(clock.wall(now)).Abs(); drift > time.Minute {
		t.Errorf("the converted reading is %v away from the wall clock", drift)
	}
}

// checkDecoded fails the test when an event does not carry exactly the payload
// its kind names, or holds more than the record it came from could.
func checkDecoded(t *testing.T, ev domain.Event) {
	t.Helper()
	payloads := map[domain.Kind]bool{
		domain.KindExec:       ev.Exec != nil,
		domain.KindFork:       ev.Fork != nil,
		domain.KindExit:       ev.Exit != nil,
		domain.KindSnapshot:   ev.Snapshot != nil,
		domain.KindCgroup:     ev.Cgroup != nil,
		domain.KindCgroupGone: ev.CgroupGone != nil,
		domain.KindLoss:       ev.Loss != nil,
		domain.KindCreds:      ev.Creds != nil,
		domain.KindCode:       ev.Code != nil,
		domain.KindRefused:    ev.Refused != nil,
	}
	for kind, present := range payloads {
		if present != (kind == ev.Kind) {
			t.Fatalf("event of kind %s: payload of %s present = %t", ev.Kind, kind, present)
		}
	}

	field := func(name, value string, size int) {
		t.Helper()
		if strings.IndexByte(value, 0) >= 0 {
			t.Errorf("%s contains a NUL byte: %q", name, value)
		}
		if len(value) > size {
			t.Errorf("%s is %d bytes, more than its field of %d", name, len(value), size)
		}
	}
	var (
		task   shellwatchSwTask
		exec   shellwatchSwExecEvent
		cgroup shellwatchSwCgroupEvent
		code   shellwatchSwCodeEvent
		creds  shellwatchSwCredsEvent
		refuse shellwatchSwRefusedEvent
	)
	var p *domain.Process
	switch ev.Kind {
	case domain.KindExec:
		p = &ev.Exec.Process
	case domain.KindFork:
		p = &ev.Fork.Process
	case domain.KindSnapshot:
		p = &ev.Snapshot.Process
	case domain.KindCreds:
		p = &ev.Creds.Process
	case domain.KindCode:
		p = &ev.Code.Process
	case domain.KindRefused:
		p = &ev.Refused.Process
	}
	if p != nil {
		checkAddresses(t, p)
	}
	switch ev.Kind {
	case domain.KindExec:
		field("Comm", ev.Exec.Comm, len(task.Comm))
		field("Filename", ev.Exec.Filename, len(exec.Filename))
		total := 0
		for _, arg := range ev.Exec.Args {
			field("argument", arg, len(exec.Args))
			total += len(arg) + 1
		}
		// The last argument may have no terminator.
		if total > len(exec.Args)+1 {
			t.Errorf("the arguments take %d bytes, more than their area of %d", total, len(exec.Args))
		}
	case domain.KindFork:
		field("Comm", ev.Fork.Comm, len(task.Comm))
	case domain.KindSnapshot:
		field("Comm", ev.Snapshot.Comm, len(task.Comm))
	case domain.KindCgroup:
		field("Path", ev.Cgroup.Path, len(cgroup.Path))
	case domain.KindCreds:
		field("Comm", ev.Creds.Comm, len(task.Comm))
		field("ProgramPath", ev.Creds.ProgramPath, len(creds.Path.Name)*(len(creds.Path.Name[0])+1))
	case domain.KindCode:
		field("Comm", ev.Code.Comm, len(task.Comm))
		// The names, with a slash before each.
		field("Path", ev.Code.Path, len(code.Path.Name)*(len(code.Path.Name[0])+1))
	case domain.KindRefused:
		field("Comm", ev.Refused.Comm, len(task.Comm))
		field("Filename", ev.Refused.Filename, len(refuse.Filename))
		field("Name", ev.Refused.Name, len(refuse.Name))
		field("Asker", ev.Refused.Asker, len(refuse.Asker))
	}
}

// checkAddresses fails the test when a socket carries an address its family
// cannot have.
func checkAddresses(t *testing.T, p *domain.Process) {
	t.Helper()
	for fd, d := range p.Stdio {
		for _, end := range []netip.AddrPort{d.Sock.Local, d.Sock.Remote} {
			var ok bool
			switch d.Sock.Family {
			case domain.AFInet:
				ok = end.Addr().Is4()
			case domain.AFInet6:
				ok = end.Addr().Is6() && end.Addr().Zone() == ""
			default:
				ok = end == netip.AddrPort{}
			}
			if !ok {
				t.Errorf("descriptor %d: a socket of family %d with the address %s", fd, d.Sock.Family, end)
			}
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(nil))
	for _, raw := range ringRecords(f) {
		f.Add(raw)
		f.Add(raw[:hdrSize])
		f.Add(raw[:len(raw)-1])
	}
	f.Add(serialise(f, wireSnapshot("init", taskKernelThread)))
	full := wireExec(strings.Repeat("\xff", 256), strings.Repeat("a\x00", 256), execFilenameTruncated|execArgsTruncated)
	full.ArgsLen = ^uint32(0)
	f.Add(serialise(f, full))
	descriptors := wireFork("sh", 0)
	descriptors.Task.Stdio = [3]shellwatchSwFd{
		wireSocket(shellwatchSwSock{Family: 10, Type: 1, Protocol: 6, Lport: 22, Laddr: netip.IPv6Loopback().As16()}),
		wireSocket(shellwatchSwSock{Family: 1, Type: 1, Laddr: [16]uint8{0xff}, Raddr: [16]uint8{0x1b}}),
		{Mode: 0o010600, FsMagic: 0x50495045},
	}
	f.Add(serialise(f, descriptors))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if ev, err := decode(raw, testClock); err == nil {
			checkDecoded(t, ev)
		}
		if ev, err := decodeSnapshot(raw, testClock); err == nil {
			checkDecoded(t, ev)
		}
	})
}
