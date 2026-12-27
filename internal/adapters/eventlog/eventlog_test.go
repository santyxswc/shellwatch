/*
 * @file eventlog_test.go
 * @brief Tests and fuzz target of the recording format: lossless round trips and a strict reader.
 * @author Santiago Caicedo
 */

package eventlog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// closedStdio is how three closed descriptors are recorded.
const closedStdio = `"stdio":[null,null,null]`

// validLine is a complete recorded event.
const validLine = `{"v":7,"kind":"exec","boot_ns":1,"time":"2026-01-02T03:04:05Z",` +
	`"exec":{"proc":{"pid":2,"start_ns":3},"parent":{"pid":4,"start_ns":5},"uid":6,"euid":7,"comm":"ls",` +
	`"exe":{"dev":8,"ino":9,"owner":0,"mode":33261},"cgroup_id":10,"mnt_ns":11,"pid_ns":12,` + closedStdio + `,` +
	`"filename":"/bin/ls","args":["ls","-l"]}}`

// exeWithOwner is how the file run by the processes of these tests is recorded.
const exeWithOwner = `"exe":{"dev":8,"ino":900,"owner":33,"mode":35309}`

// hostile is a string with everything that must not reach a recording as it is.
const hostile = "a\x00\t\n\r\x1b[2J\x7f\u009b\u2028\u202e\"\\<&>\u00e9\U0001f600"

// notUTF8 is a byte string that JSON cannot hold as it is.
const notUTF8 = "\xff\xfe\x80a\xc3"

// event returns an event of a kind without its payload.
func event(kind domain.Kind) domain.Event {
	return domain.Event{Kind: kind, BootNs: 987_654_321, Time: time.Date(2026, 1, 2, 3, 4, 5, 6789, time.UTC)}
}

// process returns the facts about a process with the given name.
func process(comm string) domain.Process {
	return domain.Process{
		Key:      domain.ProcKey{PID: 42, StartNs: 1000},
		Parent:   domain.ProcKey{PID: 7, StartNs: 500},
		UID:      1000,
		EUID:     1001,
		Comm:     comm,
		Exe:      domain.FileID{Dev: 8, Ino: 900},
		ExeOwner: 33,
		ExeMode:  0o104755,
		CgroupID: 77,
		MntNS:    4026531841,
		PidNS:    4026531836,
	}
}

// Descriptors of every kind.
var (
	regularFD = domain.Descriptor{File: domain.FileID{Dev: 8, Ino: 901}, Mode: 0o100644, FSMagic: 0xef53, Flags: 1}
	dirFD     = domain.Descriptor{File: domain.FileID{Dev: 8, Ino: 2}, Mode: 0o040755, FSMagic: 0xef53}
	linkFD    = domain.Descriptor{File: domain.FileID{Dev: 8, Ino: 3}, Mode: 0o120777, FSMagic: 0xef53}
	blockFD   = domain.Descriptor{File: domain.FileID{Dev: 6, Ino: 4}, Mode: 0o060660, Rdev: 8<<20 | 1}
	ttyFD     = domain.Descriptor{
		File: domain.FileID{Dev: 24, Ino: 6}, Mode: 0o020620, Rdev: 136<<20 | 300, FSMagic: 0x1cd1, Flags: 2,
	}
	pipeFD = domain.Descriptor{File: domain.FileID{Dev: 13, Ino: 70}, Mode: 0o010600, FSMagic: 0x50495045}
	unixFD = socketFD(domain.Socket{Family: domain.AFUnix, Type: domain.SockStream, State: 1})
	tcp4FD = socketFD(tcpSocket(domain.AFInet, "10.0.0.5:51000", "192.0.2.1:4444"))
	tcp6FD = socketFD(tcpSocket(domain.AFInet6, "[2001:db8::1]:22", "[::1]:50000"))
	// mappedFD is an IPv6 socket talking IPv4.
	mappedFD = socketFD(tcpSocket(domain.AFInet6, "[::ffff:10.0.0.5]:80", "[::ffff:192.0.2.1]:4444"))
	// bareFD is an internet socket whose addresses are not known.
	bareFD = socketFD(domain.Socket{Family: domain.AFInet})
)

// socketFD returns a descriptor holding the given socket.
func socketFD(s domain.Socket) domain.Descriptor {
	return domain.Descriptor{
		File: domain.FileID{Dev: 9, Ino: 5000}, Mode: 0o140777, FSMagic: 0x534f434b, Flags: 2, Sock: s,
	}
}

// tcpSocket returns an established TCP connection between the two ends.
func tcpSocket(family uint16, local, remote string) domain.Socket {
	return domain.Socket{
		Family: family, Type: domain.SockStream, Protocol: 6, State: 1,
		Local:  netip.MustParseAddrPort(local),
		Remote: netip.MustParseAddrPort(remote),
	}
}

// withStdio returns the event, which must be about a process, with the given
// descriptors.
func withStdio(ev domain.Event, fds ...domain.Descriptor) domain.Event {
	p := processOf(ev)
	copy(p.Stdio[:], fds)
	return ev
}

// execEvent returns an exec event with the given strings.
func execEvent(comm, filename string, args ...string) domain.Event {
	ev := event(domain.KindExec)
	ev.Exec = &domain.Exec{Process: process(comm), Filename: filename, Args: args}
	return ev
}

// helperExecEvent returns the execution of a program that the kernel started by itself.
func helperExecEvent() domain.Event {
	ev := execEvent("x", "/sbin/x", "x")
	ev.Exec.Helper = true
	return ev
}

// forkEvent returns a fork event.
func forkEvent(comm string) domain.Event {
	ev := event(domain.KindFork)
	ev.Fork = &domain.Fork{Process: process(comm)}
	return ev
}

// exitEvent returns an exit event.
func exitEvent() domain.Event {
	ev := event(domain.KindExit)
	ev.Exit = &domain.Exit{Proc: domain.ProcKey{PID: 42, StartNs: 1000}, Code: 3<<8 | 9}
	return ev
}

// snapshotEvent returns a snapshot event with the given strings.
func snapshotEvent(comm, exePath string) domain.Event {
	ev := event(domain.KindSnapshot)
	ev.Snapshot = &domain.Snapshot{Process: process(comm), ExePath: exePath}
	return ev
}

// cgroupEvent returns the event of a control group with the given path.
func cgroupEvent(path string) domain.Event {
	ev := event(domain.KindCgroup)
	ev.Cgroup = &domain.Cgroup{ID: 5150, Path: path}
	return ev
}

// cgroupGoneEvent returns the event of a removed control group.
func cgroupGoneEvent() domain.Event {
	ev := event(domain.KindCgroupGone)
	ev.CgroupGone = &domain.CgroupGone{ID: 5150}
	return ev
}

// lossEvent returns a loss event.
func lossEvent(lost map[domain.Kind]uint64) domain.Event {
	ev := event(domain.KindLoss)
	ev.Loss = &domain.Loss{Lost: lost}
	return ev
}

// credsEvent returns a change of credentials with every field set.
func credsEvent() domain.Event {
	ev := event(domain.KindCreds)
	ev.Creds = &domain.Creds{
		Process: process("su"),
		Old: domain.Cred{
			UID: 1, EUID: 2, SUID: 3, FSUID: 4, GID: 5, EGID: 6, SGID: 7, FSGID: 8,
			Effective: 9, Permitted: 10, Inheritable: 11, Bounding: 12, Ambient: 13,
			UserNS: 14, UserNSLevel: 15, MapsRoot: true,
		},
		New: domain.Cred{
			UID: 21, EUID: 22, SUID: 23, FSUID: 24, GID: 25, EGID: 26, SGID: 27, FSGID: 28,
			Effective: ^domain.CapSet(0), Permitted: 30, Inheritable: 31, Bounding: 32, Ambient: 33,
			UserNS: 34, UserNSLevel: 35, MapsRoot: true,
		},
		InExec: true,
		Program: domain.Program{
			File: domain.FileID{Dev: 41, Ino: 42}, Owner: 43, Group: 46, Mode: 44, RunsAs: 45,
			DirOwner: 47, DirGroup: 48, DirMode: 49,
		},
		ProgramPath: "usr/bin/su", ProgramPathTruncated: true,
	}
	return ev
}

// unnotedCredsEvent returns the change of an execution whose program the kernel
// could not note down.
func unnotedCredsEvent() domain.Event {
	ev := credsEvent()
	ev.Creds.Program, ev.Creds.ProgramUnknown = domain.Program{}, true
	ev.Creds.ProgramPath, ev.Creds.ProgramPathTruncated = "", false
	return ev
}

// foundCredsEvent returns credentials that nobody installed, with no execution
// and no program.
func foundCredsEvent(inPlace bool) domain.Event {
	ev := credsEvent()
	ev.Creds.InExec, ev.Creds.Program = false, domain.Program{}
	ev.Creds.ProgramPath, ev.Creds.ProgramPathTruncated = "", false
	ev.Creds.Found, ev.Creds.InPlace = true, inPlace
	return ev
}

// missedExecEvent returns credentials that an execution prepared and that were
// found installed: every field of the program is there.
func missedExecEvent() domain.Event {
	ev := credsEvent()
	ev.Creds.Found = true
	return ev
}

// codeEvent returns a file of code with every field set.
func codeEvent() domain.Event {
	ev := event(domain.KindCode)
	ev.Code = &domain.Code{
		Process: process("su"),
		File:    domain.FileID{Dev: 51, Ino: 52},
		Owner:   53, Group: 60, Mode: 54,
		Path: "tmp/evil.so", PathTruncated: true,
		Giver: domain.Program{
			File: domain.FileID{Dev: 55, Ino: 56}, Owner: 57, Group: 61, Mode: 58, RunsAs: 59,
			DirOwner: 62, DirGroup: 63, DirMode: 64,
		},
		Helper: true, Executed: true, InExec: true,
	}
	return ev
}

// plainCodeEvent returns a file of code with nothing that may be left out.
func plainCodeEvent(path string) domain.Event {
	ev := event(domain.KindCode)
	ev.Code = &domain.Code{Process: process("su"), Path: path}
	return ev
}

// executedCodeEvent returns a file that a process asks to execute.
func executedCodeEvent() domain.Event {
	ev := codeEvent()
	ev.Code.InExec = false
	return ev
}

// refusedEvent returns an execution that was refused, with every field set.
func refusedEvent() domain.Event {
	ev := event(domain.KindRefused)
	ev.Refused = &domain.Refused{
		Process: process("nc"),
		File:    domain.FileID{Dev: 71, Ino: 72}, FileLayer: domain.FileID{Dev: 73, Ino: 74},
		FileSize: 75, FileOwner: 76, FileGroup: 77, FileMode: 78,
		Filename: "/bin/sh", FilenameTruncated: true,
		Name: "dash", Asker: "nc.openbsd", ByFile: true, ByAsker: true,
	}
	return ev
}

// plainRefusedEvent returns a refusal with nothing that may be left out.
func plainRefusedEvent(filename string) domain.Event {
	ev := event(domain.KindRefused)
	ev.Refused = &domain.Refused{Process: process("nc"), Filename: filename}
	return ev
}

// moduleEvent returns a module that the kernel took from a file.
func moduleEvent() domain.Event {
	ev := event(domain.KindModule)
	ev.Module = &domain.Module{
		Process: process("insmod"),
		Name:    "lab", Release: "6.12.0-lab", Taints: domain.TaintOutOfTree, SigChecked: true,
		FromFile: true, File: domain.FileID{Dev: 8, Ino: 950}, Owner: 1000, Group: 100, Mode: 0o100644,
		DirOwner: 0, DirGroup: 0, DirMode: 0o041777, Path: "/tmp/x/lab.ko",
	}
	return ev
}

// memoryModuleEvent returns a module that a process handed over from memory.
func memoryModuleEvent() domain.Event {
	ev := event(domain.KindModule)
	ev.Module = &domain.Module{Process: process("python3"), Name: "lab", Release: "6.12.0-lab", FromMemory: true, Signed: true, SigChecked: true}
	return ev
}

// bpfEvent returns a BPF program that the kernel took.
func bpfEvent() domain.Event {
	ev := event(domain.KindBPF)
	ev.BPF = &domain.BPFProgram{
		Process: process("loader"),
		ID:      61, Type: domain.BPFTracing, AttachType: 24, Insns: 212, Name: "hide", AttachTo: "filldir64",
	}
	return ev
}

// accountEvent returns a file of the accounts that was given to a new file.
func accountEvent() domain.Event {
	ev := event(domain.KindAccount)
	ev.Account = &domain.AccountChange{
		Process: process("useradd"),
		Dir:     domain.DirEtc, Name: "passwd", How: domain.AccountRenamed, Other: "passwd+", OtherHere: true,
		File: domain.FileID{Dev: 8, Ino: 960}, Owner: 0, Group: 0, Mode: 0o100644, Links: 1, Size: 2048,
	}
	return ev
}

// sudoersEvent returns a file of sudoers.d that was made and opened only to
// write, with a name that is not UTF-8.
func sudoersEvent(name string) domain.Event {
	ev := event(domain.KindAccount)
	ev.Account = &domain.AccountChange{
		Process: process("sh"),
		Dir:     domain.DirSudoers, Name: name, NameTruncated: true, How: domain.AccountOpened, Created: true, WriteOnly: true,
		File: domain.FileID{Dev: 8, Ino: 961}, Owner: 0, Group: 0, Mode: 0o100440, Links: 1,
	}
	return ev
}

// linkEvent returns a file of the accounts that became a symbolic link, of
// which there is no file to tell about.
func linkEvent() domain.Event {
	ev := event(domain.KindAccount)
	ev.Account = &domain.AccountChange{
		Process: process("ln"), Dir: domain.DirEtc, Name: "doas.conf", How: domain.AccountSymlinked, Other: "/tmp/x", OtherTruncated: true,
	}
	return ev
}

// helpersEvent returns what the kernel is set up to start.
func helpersEvent(paths ...string) domain.Event {
	ev := event(domain.KindHelpers)
	ev.Helpers = &domain.Helpers{Paths: append([]string{}, paths...)}
	return ev
}

// readAll reads every event of a recording.
func readAll(data []byte) ([]domain.Event, error) {
	r := NewReader(bytes.NewReader(data))
	var events []domain.Event
	for {
		ev, err := r.Next(context.Background())
		if errors.Is(err, io.EOF) {
			return events, r.Close()
		}
		if err != nil {
			return events, err
		}
		events = append(events, ev)
	}
}

// assertPrintable fails when a written line is not one line of printable ASCII.
func assertPrintable(t *testing.T, line []byte) {
	t.Helper()
	body, ok := bytes.CutSuffix(line, []byte("\n"))
	if !ok {
		t.Fatalf("the line does not end in a newline: %q", line)
	}
	for _, c := range body {
		if c < 0x20 || c > 0x7e {
			t.Fatalf("the line %q holds a byte that is not printable ASCII", line)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	truncated := execEvent("ls", "/bin/ls", "ls")
	truncated.Exec.FilenameTruncated = true
	truncated.Exec.ArgsTruncated = true
	kernelThread := snapshotEvent("kthreadd", "")
	kernelThread.Snapshot.KernelThread = true
	kernelThread.Snapshot.Exe = domain.FileID{}
	kernelThread.Snapshot.ExeOwner, kernelThread.Snapshot.ExeMode = 0, 0
	cutPath := cgroupEvent("/a")
	cutPath.Cgroup.PathTruncated = true
	cutPath.Cgroup.Existing = true
	linked := execEvent("worker", "/tmp/worker", "worker")
	linked.Exec.ExeName = "bash"
	strange := execEvent("worker", "/tmp/worker")
	strange.Exec.ExeName = notUTF8
	plainCreds := event(domain.KindCreds)
	plainCreds.Creds = &domain.Creds{Process: process("su")}
	hostileName := execEvent("worker", "/tmp/worker")
	hostileName.Exec.ExeName = hostile
	noProgram := credsEvent()
	noProgram.Creds.InExec, noProgram.Creds.Program = false, domain.Program{}
	noProgram.Creds.ProgramPath, noProgram.Creds.ProgramPathTruncated = "", false
	oddProgram := credsEvent()
	oddProgram.Creds.ProgramPath, oddProgram.Creds.ProgramPathTruncated = notUTF8, false
	runsAsOnly := credsEvent()
	runsAsOnly.Creds.Program = domain.Program{RunsAs: 1000}
	runsAsOnly.Creds.ProgramPath, runsAsOnly.Creds.ProgramPathTruncated = "", false

	onOverlay := execEvent("ls", "/bin/ls")
	onOverlay.Exec.ExeLayer = domain.FileID{Dev: 11, Ino: 910}
	sized := execEvent("ls", "/bin/ls")
	sized.Exec.ExeSize = 125_000

	inMemory := execEvent("x", "/proc/self/fd/3", "x")
	inMemory.Exec.Nameless, inMemory.Exec.Anonymous, inMemory.Exec.ExeFS = true, true, 0x01021994
	removed := execEvent("x", "/proc/self/fd/3", "x")
	removed.Exec.Nameless, removed.Exec.ExeFS, removed.Exec.DirOwner, removed.Exec.DirMode = true, 0xef53, 1000, 0o41777

	tests := []struct {
		name     string
		ev       domain.Event
		contains []string
	}{
		{
			name: "exec of a file that is only in memory", ev: inMemory,
			contains: []string{`"args":["x"],"nameless":true,"anonymous":true,"exe_fs":16914836}}`},
		},
		{
			name: "exec of a file that was removed", ev: removed,
			contains: []string{`"args":["x"],"nameless":true,"exe_fs":61267,"exe_dir":{"owner":1000,"mode":17407}}}`},
		},
		{name: "exec on an overlay", ev: onOverlay, contains: []string{exeWithOwner + `,"exe_layer":{"dev":11,"ino":910},"cgroup_id"`}},
		{name: "exec with the size of the file", ev: sized, contains: []string{exeWithOwner + `,"exe_size":125000,"cgroup_id"`}},
		{name: "exec", ev: execEvent("ls", "/bin/ls", "ls", "-l"), contains: []string{`"args":["ls","-l"]`}},
		{name: "truncated exec", ev: truncated, contains: []string{`"filename_truncated":true`, `"args_truncated":true`}},
		{name: "exec by the kernel itself", ev: helperExecEvent(), contains: []string{`"args":["x"],"helper":true}}`}},
		{name: "empty strings", ev: execEvent("", ""), contains: []string{`"comm":""`, `"filename":""`}},
		{name: "empty arguments", ev: execEvent("ls", "/bin/ls", "", ""), contains: []string{`"args":["",""]`}},
		{name: "hostile exec", ev: execEvent(hostile, hostile, hostile, "plain", hostile)},
		{
			name:     "exec that is not UTF-8",
			ev:       execEvent("\xff\xfe", notUTF8, notUTF8, "plain", notUTF8),
			contains: []string{`"comm":{"b64":"//4="}`, `"filename":{"b64":`, `"args":[{"b64":`},
		},
		// A recording is a log, not HTML: these stay readable.
		{
			name:     "HTML characters",
			ev:       execEvent("<&>", "/tmp/<a>&b", "<&>"),
			contains: []string{`"comm":"<&>"`, `"filename":"/tmp/<a>&b"`, `"args":["<&>"]`},
		},
		{name: "exec through a link", ev: linked, contains: []string{`"filename":"/tmp/worker","exe_name":"bash"`}},
		{name: "exec of a file with a name that is not UTF-8", ev: strange, contains: []string{`"exe_name":{"b64":`}},
		{name: "exec of a file with a hostile name", ev: hostileName},
		{name: "fork", ev: forkEvent("sh")},
		{name: "hostile fork", ev: forkEvent(hostile)},
		{name: "fork that is not UTF-8", ev: forkEvent(notUTF8)},
		{
			name:     "closed descriptors",
			ev:       forkEvent("sh"),
			contains: []string{closedStdio},
		},
		{name: "files", ev: withStdio(forkEvent("sh"), regularFD, dirFD, linkFD)},
		{
			name:     "devices and a pipe",
			ev:       withStdio(execEvent("sh", "/bin/sh"), ttyFD, blockFD, pipeFD),
			contains: []string{`"rdev":142606636`},
		},
		{
			name:     "sockets with addresses",
			ev:       withStdio(snapshotEvent("sh", "/bin/sh"), tcp4FD, tcp6FD, mappedFD),
			contains: []string{`"local":"10.0.0.5:51000","remote":"192.0.2.1:4444"`, `"local":"[2001:db8::1]:22","remote":"[::1]:50000"`},
		},
		{
			name:     "sockets without addresses",
			ev:       withStdio(forkEvent("sh"), unixFD, bareFD, socketFD(domain.Socket{})),
			contains: []string{`"sock":{"family":1,"type":1,"state":1}}`, `"sock":{"family":2,"type":0,"state":0}}`},
		},
		{name: "exit", ev: exitEvent()},
		{name: "owner and mode of an exec", ev: execEvent("ls", "/bin/ls"), contains: []string{exeWithOwner}},
		{name: "owner and mode of a fork", ev: forkEvent("sh"), contains: []string{exeWithOwner}},
		{name: "owner and mode of a snapshot", ev: snapshotEvent("sh", "/bin/sh"), contains: []string{exeWithOwner}},
		{name: "snapshot", ev: snapshotEvent("init", "/sbin/init")},
		{name: "kernel thread", ev: kernelThread, contains: []string{`"kernel_thread":true`, `"exe_path":""`}},
		{name: "hostile snapshot", ev: snapshotEvent(hostile, hostile)},
		{name: "snapshot that is not UTF-8", ev: snapshotEvent(notUTF8, notUTF8)},
		{name: "cgroup", ev: cgroupEvent("/system.slice")},
		{name: "cut and existing cgroup", ev: cutPath, contains: []string{`"path_truncated":true`, `"existing":true`}},
		{name: "hostile cgroup", ev: cgroupEvent(hostile)},
		{name: "cgroup that is not UTF-8", ev: cgroupEvent(notUTF8), contains: []string{`"path":{"b64":`}},
		{name: "cgroup gone", ev: cgroupGoneEvent()},
		{
			name: "creds with every field", ev: credsEvent(),
			contains: []string{`"userns_level":15,"maps_root":true`, `"in_exec":true`, `"cap_effective":18446744073709551615`},
		},
		{
			name: "creds with nothing optional", ev: plainCreds,
			contains: []string{`"old":{"uid":0,"euid":0,`, `"cap_ambient":0,"userns":0},"new":{`},
		},
		{name: "creds with no program", ev: noProgram, contains: []string{`"maps_root":true}}}`}},
		{
			name: "creds of an unknown program", ev: unnotedCredsEvent(),
			contains: []string{`"in_exec":true,"program_unknown":true}}`},
		},
		{
			name: "creds with a program that says one thing", ev: runsAsOnly,
			contains: []string{`"program":{"dev":0,"ino":0,"owner":0,"mode":0,"group":0,"runs_as":1000,"dir":{"owner":0,"group":0,"mode":0}}`},
		},
		{
			name: "creds found that an execution prepared", ev: missedExecEvent(),
			contains: []string{`"in_exec":true,"program":{"dev":41,"ino":42,"owner":43,"mode":44,"group":46,"runs_as":45,"dir":{"owner":47,"group":48,"mode":49}},"program_path":"usr/bin/su","program_path_truncated":true,"found":true}}`},
		},
		{name: "creds found replaced", ev: foundCredsEvent(false), contains: []string{`"maps_root":true},"found":true}}`}},
		{
			name: "creds found written over", ev: foundCredsEvent(true),
			contains: []string{`"maps_root":true},"found":true,"in_place":true}}`},
		},
		{
			name: "code with every field", ev: codeEvent(),
			contains: []string{`"path_truncated":true`, `"giver":{"dev":55,`, `"executed":true,"in_exec":true`},
		},
		{name: "code that is being executed", ev: executedCodeEvent(), contains: []string{`"dir":{"owner":62,"group":63,"mode":64}},"helper":true,"executed":true}}`}},
		{
			name: "code with nothing optional", ev: plainCodeEvent(""),
			contains: []string{`"file":{"dev":0,"ino":0,"owner":0,"mode":0,"group":0},"path":""}}`},
		},
		{name: "code with a hostile path", ev: plainCodeEvent(hostile)},
		{name: "code with a path that is not UTF-8", ev: plainCodeEvent(notUTF8), contains: []string{`"path":{"b64":`}},
		{name: "code with descriptors", ev: withStdio(codeEvent(), ttyFD, pipeFD, tcp4FD)},
		{
			name: "refused with every field", ev: refusedEvent(),
			contains: []string{`"kind":"refused"`, `"file":{"dev":71,"ino":72,"owner":76,"mode":78,"group":77}`, `"filename_truncated":true`, `"by_file":true,"by_asker":true`},
		},
		{name: "refused with nothing optional", ev: plainRefusedEvent("")},
		{name: "refused with a hostile path", ev: plainRefusedEvent(hostile)},
		{name: "refused with a path that is not UTF-8", ev: plainRefusedEvent(notUTF8), contains: []string{`"filename":{"b64":`}},
		{name: "refused with descriptors", ev: withStdio(refusedEvent(), tcp4FD, tcp4FD, pipeFD)},
		{
			name: "module from a file", ev: moduleEvent(),
			contains: []string{`"name":"lab","release":"6.12.0-lab","taints":4096,"sig_checked":true,` +
				`"file":{"dev":8,"ino":950,"owner":1000,"mode":33188,"group":100},"dir":{"owner":0,"group":0,"mode":17407},"path":"/tmp/x/lab.ko"}}`},
		},
		{
			name: "module from memory", ev: memoryModuleEvent(),
			contains: []string{`"name":"lab","release":"6.12.0-lab","sig_checked":true,"signed":true,"from_memory":true}}`},
		},
		{name: "module with descriptors", ev: withStdio(moduleEvent(), tcp4FD, tcp4FD, pipeFD)},
		{
			name: "bpf program", ev: bpfEvent(),
			contains: []string{`"id":61,"type":26,"attach_type":24,"insns":212,"name":"hide","attach_to":"filldir64"}}`},
		},
		{
			name: "account file", ev: accountEvent(),
			contains: []string{`"dir":1,"name":"passwd","how":"renamed","other":"passwd+","other_here":true,` +
				`"file":{"dev":8,"ino":960,"owner":0,"mode":33188,"group":0},"links":1,"size":2048}}`},
		},
		{
			name: "account file with a name that is not UTF-8", ev: sudoersEvent(notUTF8),
			contains: []string{`"dir":2,"name":{"b64":`, `"name_truncated":true,"how":"opened","created":true,"write_only":true,`},
		},
		{name: "account file with a hostile name", ev: sudoersEvent(hostile)},
		{
			name: "account file that became a link", ev: linkEvent(),
			contains: []string{`"dir":1,"name":"doas.conf","how":"symlinked","other":"/tmp/x","other_truncated":true}}`},
		},
		{name: "account file with descriptors", ev: withStdio(accountEvent(), tcp4FD, tcp4FD, pipeFD)},
		{name: "creds of a program with a path that is not UTF-8", ev: oddProgram, contains: []string{`"program_path":{"b64":`}},
		{
			name: "helpers", ev: helpersEvent("/sbin/modprobe", "/opt/my tools/x"),
			contains: []string{`"helpers":{"paths":["/sbin/modprobe","/opt/my tools/x"]}}`},
		},
		{name: "helpers with no paths", ev: helpersEvent(), contains: []string{`"helpers":{"paths":[]}}`}},
		{name: "helpers with a hostile path and an empty one", ev: helpersEvent(hostile, "")},
		{name: "helpers with a path that is not UTF-8", ev: helpersEvent(notUTF8), contains: []string{`"paths":[{"b64":`}},
		{name: "creds with descriptors", ev: withStdio(credsEvent(), ttyFD, pipeFD, tcp4FD)},
		{
			name: "loss",
			ev: lossEvent(map[domain.Kind]uint64{
				domain.KindExec: 3, domain.KindFork: 0, domain.KindExit: ^uint64(0),
				domain.KindCgroup: 1, domain.KindCgroupGone: 2,
			}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := NewWriter(&buf).Emit(tt.ev); err != nil {
				t.Fatalf("Emit: %v", err)
			}
			assertPrintable(t, buf.Bytes())
			for _, want := range tt.contains {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("line %q does not contain %q", buf.String(), want)
				}
			}

			got, err := readAll(buf.Bytes())
			if err != nil {
				t.Fatalf("read back: %v", err)
			}
			if len(got) != 1 || !reflect.DeepEqual(got[0], tt.ev) {
				t.Errorf("read back %+v, want %+v", got, tt.ev)
			}
		})
	}
}

func TestAnExecWithoutTheNameOfItsImageWritesNoKeyForIt(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf).Emit(execEvent("ls", "/bin/ls", "ls")); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if strings.Contains(buf.String(), "exe_name") {
		t.Errorf("line %q has an exe_name key", buf.String())
	}
	// Nor for what a sensor from before did not say about the file.
	for _, key := range []string{"nameless", "anonymous", "exe_fs", "exe_dir"} {
		if strings.Contains(buf.String(), key) {
			t.Errorf("line %q has a %s key", buf.String(), key)
		}
	}
}

func TestWriterNormalisesTimeToUTC(t *testing.T) {
	ev := execEvent("ls", "/bin/ls")
	ev.Time = ev.Time.In(time.FixedZone("test", 3600))

	var buf bytes.Buffer
	if err := NewWriter(&buf).Emit(ev); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if want := `"time":"2026-01-02T03:04:05.000006789Z"`; !strings.Contains(buf.String(), want) {
		t.Errorf("line %q does not contain %q", buf.String(), want)
	}
}

// failingWriter refuses every write.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriterErrors(t *testing.T) {
	broken := errors.New("disk full")

	tests := []struct {
		name string
		w    io.Writer
		ev   domain.Event
		is   error
		says string
	}{
		{name: "exec without payload", ev: event(domain.KindExec), is: errNoPayload},
		{name: "fork without payload", ev: event(domain.KindFork), is: errNoPayload},
		{name: "exit without payload", ev: event(domain.KindExit), is: errNoPayload},
		{name: "snapshot without payload", ev: event(domain.KindSnapshot), is: errNoPayload},
		{name: "creds without payload", ev: event(domain.KindCreds), is: errNoPayload},
		{name: "code without payload", ev: event(domain.KindCode), is: errNoPayload},
		{name: "helpers without payload", ev: event(domain.KindHelpers), is: errNoPayload},
		{name: "refused without payload", ev: event(domain.KindRefused), is: errNoPayload},
		{name: "cgroup without payload", ev: event(domain.KindCgroup), is: errNoPayload},
		{name: "cgroup_gone without payload", ev: event(domain.KindCgroupGone), is: errNoPayload},
		{name: "loss without payload", ev: event(domain.KindLoss), is: errNoPayload},
		{name: "loss without a map", ev: lossEvent(nil), is: errNoPayload},
		{name: "loss with an empty map", ev: lossEvent(map[domain.Kind]uint64{}), is: errNoPayload},
		{name: "unknown kind", ev: domain.Event{Kind: 200}},
		{name: "loss of an unknown kind", ev: lossEvent(map[domain.Kind]uint64{domain.KindExec: 1, 200: 1})},
		{name: "no kind", ev: domain.Event{}},
		{
			name: "address with a zone",
			ev:   withStdio(forkEvent("sh"), socketFD(tcpSocket(domain.AFInet6, "[fe80::1%eth0]:80", "[::1]:1"))),
			says: "descriptor 0: a socket address with a zone",
		},
		{
			name: "remote address with a zone",
			ev:   withStdio(execEvent("sh", "/bin/sh"), ttyFD, socketFD(tcpSocket(domain.AFInet6, "[::1]:1", "[fe80::1%\x1b]:80"))),
			says: "descriptor 1: a socket address with a zone",
		},
		{
			name: "IPv6 address on an IPv4 socket",
			ev:   withStdio(snapshotEvent("sh", "/bin/sh"), ttyFD, ttyFD, socketFD(tcpSocket(domain.AFInet, "[::1]:80", "10.0.0.1:1"))),
			says: "descriptor 2: the address [::1]:80 does not belong to a socket of family 2",
		},
		{
			name: "IPv4 address on an IPv6 socket",
			ev:   withStdio(forkEvent("sh"), socketFD(tcpSocket(domain.AFInet6, "[::1]:80", "10.0.0.1:1"))),
			says: "does not belong to a socket of family 10",
		},
		{
			name: "address on a local socket",
			ev:   withStdio(forkEvent("sh"), socketFD(tcpSocket(domain.AFUnix, "127.0.0.1:80", "127.0.0.1:81"))),
			says: "does not belong to a socket of family 1",
		},
		{
			name: "closed descriptor that describes a file",
			ev:   withStdio(forkEvent("sh"), domain.Descriptor{File: domain.FileID{Dev: 9, Ino: 1}}),
			says: "descriptor 0: a closed descriptor that describes a file",
		},
		{
			name: "socket described on a regular file",
			ev: withStdio(forkEvent("sh"), ttyFD, domain.Descriptor{
				File: domain.FileID{Dev: 9, Ino: 1}, Mode: 0o100644, Sock: tcpSocket(domain.AFInet, "10.0.0.1:1", "10.0.0.2:2"),
			}),
			says: "descriptor 1: a socket described on a file that is not one",
		},
		{name: "underlying writer fails", w: failingWriter{broken}, ev: execEvent("ls", "/bin/ls"), is: broken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := tt.w
			if w == nil {
				w = &buf
			}
			err := NewWriter(w).Emit(tt.ev)
			if err == nil {
				t.Fatal("Emit reported no error")
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want it to wrap %v", err, tt.is)
			}
			if !strings.Contains(err.Error(), tt.says) {
				t.Errorf("error = %v, want it to say %q", err, tt.says)
			}
			if buf.Len() != 0 {
				t.Errorf("output = %q, want nothing", buf.String())
			}
		})
	}
}

func TestReaderRejects(t *testing.T) {
	replace := func(old, repl string) string {
		if !strings.Contains(validLine, old) {
			t.Fatalf("test bug: %q is not in the valid line", old)
		}
		return strings.Replace(validLine, old, repl, 1)
	}
	line := func(kind, payloads string) string {
		return `{"v":7,"kind":"` + kind + `","boot_ns":1,"time":"2026-01-02T03:04:05Z"` + payloads + `}`
	}
	stdio := func(elements string) string {
		return replace(closedStdio, `"stdio":[`+elements+`]`)
	}
	sock := func(object string) string {
		return stdio(`{"dev":9,"ino":1,"mode":49663,"fs":1397703499,"flags":2,"sock":` + object + `},null,null`)
	}
	ends := func(family, local string) string {
		return sock(`{"family":` + family + `,"type":1,"protocol":6,"state":1,"local":"` + local + `"}`)
	}
	const (
		gone = `,"cgroup_gone":{"id":1}`
		exit = `,"exit":{"proc":{"pid":2,"start_ns":3},"code":0}`
	)

	tests := []struct {
		name string
		line string
		want string
	}{
		{name: "unknown field", line: replace(`"v":7`, `"v":7,"extra":true`), want: "unknown field"},
		{name: "unknown field in exec", line: replace(`"uid":6`, `"uid":6,"gid":0`), want: "unknown field"},
		{name: "unknown field in text", line: replace(`"comm":"ls"`, `"comm":{"b64":"","x":1}`), want: "unknown field"},
		{name: "bad base64", line: replace(`"comm":"ls"`, `"comm":{"b64":"!!"}`), want: "decode b64"},
		{name: "text of a wrong type", line: replace(`"comm":"ls"`, `"comm":5`), want: "want a string"},
		{name: "argument of a wrong type", line: replace(`"-l"`, `5`), want: "want a string"},
		{
			name: "version 1 line",
			line: `{"v":1,"kind":"exec","boot_ns":1,"time":"2026-01-02T03:04:05Z",` +
				`"exec":{"proc":{"pid":2,"start_ns":3},"parent":{"pid":4,"start_ns":5},"uid":6,"euid":7,` +
				`"comm":"ls","filename":"/bin/ls"}}`,
			want: "version 1 is not supported",
		},
		{
			name: "version 2 line",
			line: strings.Replace(replace(`"v":7`, `"v":2`), closedStdio+`,`, ``, 1),
			want: "version 2 is not supported",
		},
		{
			name: "version 3 line",
			line: `{"v":3,"kind":"fork","boot_ns":1,"time":"2026-01-02T03:04:05Z",` +
				`"fork":{"proc":{"pid":2,"start_ns":3},"parent":{"pid":4,"start_ns":5},"uid":6,"euid":7,"comm":"ls",` +
				`"exe":{"dev":8,"ino":9},"cgroup_id":10,"mnt_ns":11,"pid_ns":12,` + closedStdio + `}}`,
			want: "version 3 is not supported",
		},
		{name: "later version", line: replace(`"v":7`, `"v":8`), want: "version 8 is not supported"},
		{name: "version before refusals and pods were recorded", line: replace(`"v":7`, `"v":6`), want: "version 6 is not supported"},
		{name: "version before credentials were recorded", line: replace(`"v":7`, `"v":5`), want: "version 5 is not supported"},
		{name: "version before answers were recorded", line: replace(`"v":7`, `"v":4`), want: "version 4 is not supported"},
		{name: "missing version", line: replace(`"v":7,`, ``), want: "version 0 is not supported"},
		{name: "owner where version 3 had it", line: replace(`"-l"]`, `"-l"],"exe_owner":0`), want: `unknown field "exe_owner"`},
		{name: "mode where version 3 had it", line: replace(`"-l"]`, `"-l"],"exe_mode":33261`), want: `unknown field "exe_mode"`},
		{name: "unknown field in the executable", line: replace(`"ino":9`, `"ino":9,"gid":0`), want: "unknown field"},
		{name: "executable without its owner", line: replace(`"owner":0,`, ``), want: "not in canonical form"},
		{name: "executable without its mode", line: replace(`,"mode":33261`, ``), want: "not in canonical form"},

		{name: "IPv4 socket with an IPv6 address", line: ends("2", "[::1]:80"), want: "does not belong to a socket of family 2"},
		{name: "IPv6 socket with an IPv4 address", line: ends("10", "127.0.0.1:80"), want: "does not belong to a socket of family 10"},
		{name: "local socket with an address", line: ends("1", "127.0.0.1:80"), want: "does not belong to a socket of family 1"},
		{name: "address with a zone", line: ends("10", "[fe80::1%eth0]:80"), want: "a socket address with a zone"},
		{name: "zone holding an escape sequence", line: ends("10", `[fe80::1%\u001b[2J]:80`), want: "a socket address with a zone"},
		{name: "address that does not parse", line: ends("2", "localhost:80"), want: "socket address"},
		{
			name: "closed descriptor that describes a file",
			line: stdio(`{"dev":9,"ino":1,"mode":0,"fs":0,"flags":0},null,null`),
			want: "a closed descriptor that describes a file",
		},
		{
			name: "socket described on a regular file",
			line: stdio(`{"dev":9,"ino":1,"mode":33188,"fs":0,"flags":0,"sock":{"family":2,"type":1,"protocol":6,"state":1}},null,null`),
			want: "a socket described on a file that is not one",
		},
		{name: "unparsable address holding an escape sequence", line: ends("2", `\u001b[2J:80`), want: "socket address"},
		{name: "unparsable port holding an escape sequence", line: ends("2", `127.0.0.1:\u001b[2J`), want: "socket address"},
		{name: "address without a port", line: ends("2", "127.0.0.1"), want: "socket address"},
		{
			name: "remote address that does not parse",
			line: sock(`{"family":2,"type":1,"state":1,"remote":"x"}`),
			want: "socket address",
		},
		{name: "address spelled in full", line: ends("10", "[0:0:0:0:0:0:0:1]:80"), want: "not in canonical form"},
		{name: "port with a leading zero", line: ends("2", "127.0.0.1:080"), want: "not in canonical form"},
		{name: "empty address", line: ends("2", ""), want: "not in canonical form"},
		{name: "no stdio", line: replace(closedStdio+`,`, ``), want: "not in canonical form"},
		{name: "null stdio", line: replace(closedStdio, `"stdio":null`), want: "not in canonical form"},
		{name: "two descriptors", line: stdio(`null,null`), want: "not in canonical form"},
		{name: "four descriptors", line: stdio(`null,null,null,null`), want: "not in canonical form"},
		{
			name: "zero descriptor written as an object",
			line: stdio(`{"dev":0,"ino":0,"mode":0,"fs":0,"flags":0},null,null`),
			want: "not in canonical form",
		},
		{name: "zero sock object", line: sock(`{"family":0,"type":0,"state":0}`), want: "not in canonical form"},
		{name: "unknown field in a descriptor", line: stdio(`{"x":1},null,null`), want: "unknown field"},
		{name: "unknown field in a socket", line: sock(`{"x":1}`), want: "unknown field"},
		{name: "unknown kind", line: replace(`"kind":"exec"`, `"kind":"ptrace"`), want: `unknown event kind "ptrace"`},
		{name: "no exec object", line: line("exec", ""), want: `without its "exec" object`},
		{name: "no fork object", line: line("fork", ""), want: `without its "fork" object`},
		{name: "no exit object", line: line("exit", ""), want: `without its "exit" object`},
		{name: "no snapshot object", line: line("snapshot", ""), want: `without its "snapshot" object`},
		{name: "no cgroup object", line: line("cgroup", ""), want: `without its "cgroup" object`},
		{name: "no cgroup_gone object", line: line("cgroup_gone", ""), want: `without its "cgroup_gone" object`},
		{name: "no loss object", line: line("loss", ""), want: `without its "loss" object`},
		{name: "empty loss object", line: line("loss", `,"loss":{}`), want: `without its "loss" object`},
		{name: "null payload", line: line("exit", `,"exit":null`), want: `without its "exit" object`},
		{name: "object of another kind", line: line("exit", gone), want: `without its "exit" object`},
		{name: "two payloads", line: line("exit", exit+gone), want: "not in canonical form"},
		{name: "empty loss beside a payload", line: line("exit", exit+`,"loss":{}`), want: "not in canonical form"},
		{name: "loss of an unknown kind", line: line("loss", `,"loss":{"execve":1}`), want: `unknown event kind "execve"`},
		{
			name: "loss keys in another order",
			line: line("loss", `,"loss":{"fork":1,"exec":1}`),
			want: "not in canonical form",
		},
		{name: "second object", line: validLine + `{}`, want: "unexpected data after the event"},
		{name: "trailing garbage", line: validLine + ` x`, want: "unexpected data after the event"},
		{name: "truncated JSON", line: validLine[:len(validLine)-1], want: "not a valid event"},
		{name: "not JSON", line: "hello", want: "not a valid event"},
		{name: "too long", line: strings.Repeat("a", MaxLineBytes+1), want: "longer than"},

		// Lines encoding/json would accept, each a second spelling of an event
		// or a line two readers could understand differently.
		{name: "repeated key", line: replace(`"uid":6`, `"uid":6,"uid":0`), want: "not in canonical form"},
		{name: "key in another case", line: replace(`"uid":6`, `"UID":6`), want: "not in canonical form"},
		{name: "keys in another order", line: replace(`"uid":6,"euid":7`, `"euid":7,"uid":6`), want: "not in canonical form"},
		{name: "null for a string", line: replace(`"comm":"ls"`, `"comm":null`), want: "not in canonical form"},
		{name: "missing string", line: replace(`"comm":"ls",`, ``), want: "not in canonical form"},
		{name: "raw invalid UTF-8", line: replace(`"comm":"ls"`, "\"comm\":\"l\xff\""), want: "not in canonical form"},
		{name: "needless escape", line: replace(`"comm":"ls"`, `"comm":"l\u0073"`), want: "not in canonical form"},
		{name: "raw character outside ASCII", line: replace(`"comm":"ls"`, "\"comm\":\"l\u00e9\""), want: "not in canonical form"},
		{name: "escape in upper case", line: replace(`"comm":"ls"`, `"comm":"l\u00E9"`), want: "not in canonical form"},
		{name: "half a surrogate pair", line: replace(`"comm":"ls"`, `"comm":"l\ud83d"`), want: "not in canonical form"},
		{name: "base64 for valid UTF-8", line: replace(`"comm":"ls"`, `"comm":{"b64":"bHM="}`), want: "not in canonical form"},
		{name: "base64 with stray bits", line: replace(`"comm":"ls"`, `"comm":{"b64":"//5="}`), want: "not in canonical form"},
		{
			name: "holdings without their object",
			line: line("holdings", ``),
			want: `holdings event without its "holdings" object`,
		},
		{
			name: "held file that is closed",
			line: line("holdings", `,"holdings":{"held":[{"proc":{"pid":2,"start_ns":3},"fd":0,"file":null}]}`),
			want: "cannot be closed",
		},
		{
			name: "held file with a bad address",
			line: line("holdings", `,"holdings":{"held":[{"proc":{"pid":2,"start_ns":3},"fd":0,"file":{"dev":9,"ino":1,"mode":49663,`+
				`"fs":1397703499,"flags":2,"sock":{"family":2,"type":1,"protocol":6,"state":1,"local":"nowhere"}}}]}`),
			want: "socket address",
		},
		{name: "creds without their object", line: line("creds", ""), want: `creds event without its "creds" object`},
		{
			name: "unknown field in old credentials",
			line: line("creds", `,"creds":{"old":{"uid":0,"keyring":1}}`),
			want: `unknown field "keyring"`,
		},
		{
			name: "unknown field in new credentials",
			line: line("creds", `,"creds":{"new":{"securebits":1}}`),
			want: `unknown field "securebits"`,
		},
		{
			name: "unknown field in the program",
			line: line("creds", `,"creds":{"program":{"dev":1,"path":"/bin/su"}}`),
			want: `unknown field "path"`,
		},
		{name: "code without its object", line: line("code", ""), want: `code event without its "code" object`},
		{
			name: "unknown field in the file of code",
			line: line("code", `,"code":{"file":{"dev":1,"name":"x"}}`),
			want: `unknown field "name"`,
		},
		{name: "helpers without their object", line: line("helpers", ""), want: `helpers event without its "helpers" object`},
		{name: "helpers with an empty object", line: line("helpers", `,"helpers":{}`), want: "not in canonical form"},
		{name: "unknown field in helpers", line: line("helpers", `,"helpers":{"modules":[]}`), want: `unknown field "modules"`},
		{name: "space between tokens", line: replace(`"v":7`, `"v": 7`), want: "not in canonical form"},
		{name: "time with an offset", line: replace(`05Z`, `05+00:00`), want: "not in canonical form"},
		{name: "time with trailing zeros", line: replace(`05Z`, `05.100Z`), want: "not in canonical form"},
		{name: "time that cannot be written in UTC", line: replace(`2026-01-02T03:04:05Z`, `0000-01-01T00:00:00+01:00`), want: "not in canonical form"},
		{name: "explicit false", line: replace(`"filename":"/bin/ls"`, `"filename":"/bin/ls","filename_truncated":false`), want: "not in canonical form"},
		{name: "empty argument list", line: replace(`["ls","-l"]`, `[]`), want: "not in canonical form"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The bad line is the third: a good one and a blank one precede it.
			got, err := readAll([]byte(validLine + "\n\n" + tt.line + "\n"))
			if err == nil {
				t.Fatalf("the line was accepted: %d events", len(got))
			}
			if len(got) != 1 {
				t.Errorf("read %d events before the error, want 1", len(got))
			}
			if !strings.Contains(err.Error(), "line 3:") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want line 3 and %q", err, tt.want)
			}
			// The error is shown on a terminal: nothing from the line may
			// reach it as a control character.
			if strings.ContainsFunc(err.Error(), func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				t.Errorf("the error holds a control character: %q", err.Error())
			}
		})
	}
}

// pinned returns one awkward event of every kind with the exact line it must be
// written as.
func pinned() []struct {
	name string
	ev   domain.Event
	line string
} {
	const head = `"boot_ns":987654321,"time":"2026-01-02T03:04:05.000006789Z",`
	const who = `"proc":{"pid":42,"start_ns":1000},"parent":{"pid":7,"start_ns":500},"uid":1000,"euid":1001,`
	const where = exeWithOwner + `,"cgroup_id":77,"mnt_ns":4026531841,"pid_ns":4026531836`

	exec := execEvent("a\tb\n\x00\x7f", "/tmp/\x1b[2J\r\b\f\"\\<&>\u00e9\u009b\u2028\u202e\U0001f600",
		"sh", "", "\xff\xfe")
	exec.Exec.FilenameTruncated = true
	exec.Exec.ArgsTruncated = true
	byKernel := execEvent("modprobe", "/sbin/modprobe", "-q")
	byKernel.Exec.Helper = true
	fork := forkEvent("kworker")
	fork.Fork.KernelThread = true
	snapshot := snapshotEvent("init", "/sbin/\u00e9")
	withStdio(exec, tcp4FD, domain.Descriptor{}, tcp6FD)
	withStdio(snapshot, ttyFD, pipeFD, unixFD)
	withArgs := snapshotEvent("sh", "/bin/sh")
	withArgs.Snapshot.Args = []string{"sh", "", "\xff\xfe"}
	cutArgs := snapshotEvent("sh", "/bin/sh")
	cutArgs.Snapshot.Args, cutArgs.Snapshot.ArgsTruncated = []string{"sh", "-"}, true
	cgroup := cgroupEvent("/a\n")
	cgroup.Cgroup.PathTruncated = true
	cgroup.Cgroup.Existing = true
	loss := lossEvent(map[domain.Kind]uint64{
		domain.KindFork: 2, domain.KindExec: 1, domain.KindCgroupGone: 4, domain.KindCgroup: 3, domain.KindExit: 5,
	})
	asked := domain.Event{Kind: domain.KindHoldings, BootNs: exec.BootNs, Time: exec.Time, Holdings: &domain.Holdings{
		Files: []domain.FileID{pipeFD.File},
		Procs: []domain.ProcKey{{PID: 42, StartNs: 1000}},
		Held: []domain.Holding{
			{Proc: domain.ProcKey{PID: 42, StartNs: 1000}, FD: 0, Descriptor: pipeFD},
			{Proc: domain.ProcKey{PID: 43, StartNs: 2000}, FD: 5, Descriptor: unixFD, Peer: domain.FileID{Dev: 9, Ino: 77}},
			{Proc: domain.ProcKey{PID: 43, StartNs: 2000}, FD: 7, Descriptor: tcp4FD},
		},
		Truncated: true,
	}}
	calledBack := domain.Event{Kind: domain.KindHoldings, BootNs: exec.BootNs, Time: exec.Time, Holdings: &domain.Holdings{}}

	return []struct {
		name string
		ev   domain.Event
		line string
	}{
		{
			name: "exec",
			ev:   exec,
			line: `{"v":7,"kind":"exec",` + head + `"exec":{` + who + `"comm":"a\tb\n\u0000\u007f",` + where + `,` +
				`"stdio":[` +
				`{"dev":9,"ino":5000,"mode":49663,"fs":1397703499,"flags":2,` +
				`"sock":{"family":2,"type":1,"protocol":6,"state":1,"local":"10.0.0.5:51000","remote":"192.0.2.1:4444"}},` +
				`null,` +
				`{"dev":9,"ino":5000,"mode":49663,"fs":1397703499,"flags":2,` +
				`"sock":{"family":10,"type":1,"protocol":6,"state":1,"local":"[2001:db8::1]:22","remote":"[::1]:50000"}}],` +
				`"filename":"/tmp/\u001b[2J\r\u0008\u000c\"\\<&>\u00e9\u009b\u2028\u202e\ud83d\ude00",` +
				`"filename_truncated":true,"args":["sh","",{"b64":"//4="}],"args_truncated":true}}`,
		},
		{
			name: "exec by the kernel itself",
			ev:   byKernel,
			line: `{"v":7,"kind":"exec",` + head + `"exec":{` + who + `"comm":"modprobe",` + where +
				`,"stdio":[null,null,null],"filename":"/sbin/modprobe","args":["-q"],"helper":true}}`,
		},
		{
			name: "fork",
			ev:   fork,
			line: `{"v":7,"kind":"fork",` + head + `"fork":{` + who + `"comm":"kworker",` +
				exeWithOwner + `,"kernel_thread":true,"cgroup_id":77,"mnt_ns":4026531841,"pid_ns":4026531836,` +
				closedStdio + `}}`,
		},
		{
			name: "exit",
			ev:   exitEvent(),
			line: `{"v":7,"kind":"exit",` + head + `"exit":{"proc":{"pid":42,"start_ns":1000},"code":777}}`,
		},
		{
			name: "snapshot",
			ev:   snapshot,
			line: `{"v":7,"kind":"snapshot",` + head + `"snapshot":{` + who + `"comm":"init",` + where + `,` +
				`"stdio":[` +
				`{"dev":24,"ino":6,"mode":8592,"rdev":142606636,"fs":7377,"flags":2},` +
				`{"dev":13,"ino":70,"mode":4480,"fs":1346981957,"flags":0},` +
				`{"dev":9,"ino":5000,"mode":49663,"fs":1397703499,"flags":2,"sock":{"family":1,"type":1,"state":1}}],` +
				`"exe_path":"/sbin/\u00e9"}}`,
		},
		{
			name: "snapshot with arguments",
			ev:   withArgs,
			line: `{"v":7,"kind":"snapshot",` + head + `"snapshot":{` + who + `"comm":"sh",` + where + `,` +
				closedStdio + `,"exe_path":"/bin/sh","args":["sh","",{"b64":"//4="}]}}`,
		},
		{
			name: "snapshot with arguments that were cut",
			ev:   cutArgs,
			line: `{"v":7,"kind":"snapshot",` + head + `"snapshot":{` + who + `"comm":"sh",` + where + `,` +
				closedStdio + `,"exe_path":"/bin/sh","args":["sh","-"],"args_truncated":true}}`,
		},
		{
			name: "cgroup",
			ev:   cgroup,
			line: `{"v":7,"kind":"cgroup",` + head +
				`"cgroup":{"id":5150,"path":"/a\n","path_truncated":true,"existing":true}}`,
		},
		{
			name: "cgroup_gone",
			ev:   cgroupGoneEvent(),
			line: `{"v":7,"kind":"cgroup_gone",` + head + `"cgroup_gone":{"id":5150}}`,
		},
		{
			name: "holdings",
			ev:   asked,
			line: `{"v":7,"kind":"holdings",` + head + `"holdings":{"files":[{"dev":13,"ino":70}],"procs":[{"pid":42,"start_ns":1000}],"held":[{"proc":{"pid":42,"start_ns":1000},"fd":0,"file":{"dev":13,"ino":70,"mode":4480,"fs":1346981957,"flags":0}},{"proc":{"pid":43,"start_ns":2000},"fd":5,"file":{"dev":9,"ino":5000,"mode":49663,"fs":1397703499,"flags":2,"sock":{"family":1,"type":1,"state":1}},"peer":{"dev":9,"ino":77}},{"proc":{"pid":43,"start_ns":2000},"fd":7,"file":{"dev":9,"ino":5000,"mode":49663,"fs":1397703499,"flags":2,"sock":{"family":2,"type":1,"protocol":6,"state":1,"local":"10.0.0.5:51000","remote":"192.0.2.1:4444"}}}],"truncated":true}}`,
		},
		{
			name: "holdings of a question about nothing",
			ev:   calledBack,
			line: `{"v":7,"kind":"holdings",` + head + `"holdings":{}}`,
		},
		{
			name: "creds",
			ev:   credsEvent(),
			line: `{"v":7,"kind":"creds",` + head + `"creds":{` + who + `"comm":"su",` + where + `,` + closedStdio + `,` +
				`"old":{"uid":1,"euid":2,"suid":3,"fsuid":4,"gid":5,"egid":6,"sgid":7,"fsgid":8,` +
				`"cap_effective":9,"cap_permitted":10,"cap_inheritable":11,"cap_bounding":12,"cap_ambient":13,` +
				`"userns":14,"userns_level":15,"maps_root":true},` +
				`"new":{"uid":21,"euid":22,"suid":23,"fsuid":24,"gid":25,"egid":26,"sgid":27,"fsgid":28,` +
				`"cap_effective":18446744073709551615,"cap_permitted":30,"cap_inheritable":31,"cap_bounding":32,` +
				`"cap_ambient":33,"userns":34,"userns_level":35,"maps_root":true},` +
				`"in_exec":true,"program":{"dev":41,"ino":42,"owner":43,"mode":44,"group":46,"runs_as":45,"dir":{"owner":47,"group":48,"mode":49}},"program_path":"usr/bin/su","program_path_truncated":true}}`,
		},
		{
			name: "creds of an unknown program",
			ev:   unnotedCredsEvent(),
			line: `{"v":7,"kind":"creds",` + head + `"creds":{` + who + `"comm":"su",` + where + `,` + closedStdio + `,` +
				`"old":{"uid":1,"euid":2,"suid":3,"fsuid":4,"gid":5,"egid":6,"sgid":7,"fsgid":8,` +
				`"cap_effective":9,"cap_permitted":10,"cap_inheritable":11,"cap_bounding":12,"cap_ambient":13,` +
				`"userns":14,"userns_level":15,"maps_root":true},` +
				`"new":{"uid":21,"euid":22,"suid":23,"fsuid":24,"gid":25,"egid":26,"sgid":27,"fsgid":28,` +
				`"cap_effective":18446744073709551615,"cap_permitted":30,"cap_inheritable":31,"cap_bounding":32,` +
				`"cap_ambient":33,"userns":34,"userns_level":35,"maps_root":true},` +
				`"in_exec":true,"program_unknown":true}}`,
		},
		{
			name: "creds found written over",
			ev:   foundCredsEvent(true),
			line: `{"v":7,"kind":"creds",` + head + `"creds":{` + who + `"comm":"su",` + where + `,` + closedStdio + `,` +
				`"old":{"uid":1,"euid":2,"suid":3,"fsuid":4,"gid":5,"egid":6,"sgid":7,"fsgid":8,` +
				`"cap_effective":9,"cap_permitted":10,"cap_inheritable":11,"cap_bounding":12,"cap_ambient":13,` +
				`"userns":14,"userns_level":15,"maps_root":true},` +
				`"new":{"uid":21,"euid":22,"suid":23,"fsuid":24,"gid":25,"egid":26,"sgid":27,"fsgid":28,` +
				`"cap_effective":18446744073709551615,"cap_permitted":30,"cap_inheritable":31,"cap_bounding":32,` +
				`"cap_ambient":33,"userns":34,"userns_level":35,"maps_root":true},` +
				`"found":true,"in_place":true}}`,
		},
		{
			name: "code",
			ev:   codeEvent(),
			line: `{"v":7,"kind":"code",` + head + `"code":{` + who + `"comm":"su",` + where + `,` + closedStdio + `,` +
				`"file":{"dev":51,"ino":52,"owner":53,"mode":54,"group":60},"path":"tmp/evil.so","path_truncated":true,` +
				`"giver":{"dev":55,"ino":56,"owner":57,"mode":58,"group":61,"runs_as":59,"dir":{"owner":62,"group":63,"mode":64}},"helper":true,"executed":true,"in_exec":true}}`,
		},
		{
			name: "refused",
			ev:   refusedEvent(),
			line: `{"v":7,"kind":"refused",` + head + `"refused":{` + who + `"comm":"nc",` + where + `,` + closedStdio + `,` +
				`"file":{"dev":71,"ino":72,"owner":76,"mode":78,"group":77},"file_layer":{"dev":73,"ino":74},"file_size":75,` +
				`"filename":"/bin/sh","filename_truncated":true,"name":"dash","asker":"nc.openbsd","by_file":true,"by_asker":true}}`,
		},
		{
			name: "module",
			ev:   moduleEvent(),
			line: `{"v":7,"kind":"module",` + head + `"module":{` + who + `"comm":"insmod",` + where + `,` + closedStdio + `,` +
				`"name":"lab","release":"6.12.0-lab","taints":4096,"sig_checked":true,` +
				`"file":{"dev":8,"ino":950,"owner":1000,"mode":33188,"group":100},"dir":{"owner":0,"group":0,"mode":17407},"path":"/tmp/x/lab.ko"}}`,
		},
		{
			name: "bpf",
			ev:   bpfEvent(),
			line: `{"v":7,"kind":"bpf",` + head + `"bpf":{` + who + `"comm":"loader",` + where + `,` + closedStdio + `,` +
				`"id":61,"type":26,"attach_type":24,"insns":212,"name":"hide","attach_to":"filldir64"}}`,
		},
		{
			name: "account",
			ev:   accountEvent(),
			line: `{"v":7,"kind":"account",` + head + `"account":{` + who + `"comm":"useradd",` + where + `,` + closedStdio + `,` +
				`"dir":1,"name":"passwd","how":"renamed","other":"passwd+","other_here":true,` +
				`"file":{"dev":8,"ino":960,"owner":0,"mode":33188,"group":0},"links":1,"size":2048}}`,
		},
		{
			name: "helpers",
			ev:   helpersEvent("/sbin/modprobe", "\xff\xfe"),
			line: `{"v":7,"kind":"helpers",` + head + `"helpers":{"paths":["/sbin/modprobe",{"b64":"//4="}]}}`,
		},
		{
			name: "pod",
			ev: domain.Event{Kind: domain.KindPod, BootNs: exec.BootNs, Time: exec.Time, Pod: &domain.Pod{
				CgroupID: 5150, UID: "0a1b2c3d-1111-2222-3333-444455556666", Namespace: "shop", Name: "web-7c9d", Container: "app",
			}},
			line: `{"v":7,"kind":"pod",` + head + `"pod":{"cgroup_id":5150,"uid":"0a1b2c3d-1111-2222-3333-444455556666","namespace":"shop","name":"web-7c9d","container":"app"}}`,
		},
		{
			name: "pod whose container has no name, and names that are not text",
			ev: domain.Event{Kind: domain.KindPod, BootNs: exec.BootNs, Time: exec.Time, Pod: &domain.Pod{
				CgroupID: 5150, UID: "0a1b", Namespace: "a\x1b[2Jb", Name: "\xff",
			}},
			line: `{"v":7,"kind":"pod",` + head + `"pod":{"cgroup_id":5150,"uid":"0a1b","namespace":"a\u001b[2Jb","name":{"b64":"/w=="}}}`,
		},
		{
			name: "loss",
			ev:   loss,
			line: `{"v":7,"kind":"loss",` + head + `"loss":{"cgroup":3,"cgroup_gone":4,"exec":1,"exit":5,"fork":2}}`,
		},
	}
}

// TestCanonicalFormIsPinned fixes the exact bytes of a line of every kind. The
// reader accepts only what the writer produces, so a change in how the encoder
// spells anything would make old recordings unreadable; this test makes such a
// change visible.
func TestCanonicalFormIsPinned(t *testing.T) {
	for _, tt := range pinned() {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := NewWriter(&buf).Emit(tt.ev); err != nil {
				t.Fatalf("Emit: %v", err)
			}
			if got, want := buf.String(), tt.line+"\n"; got != want {
				t.Errorf("line changed:\n got %s\nwant %s", got, want)
			}
			got, err := readAll([]byte(tt.line + "\n"))
			if err != nil {
				t.Fatalf("the pinned line is rejected: %v", err)
			}
			if len(got) != 1 || !reflect.DeepEqual(got[0], tt.ev) {
				t.Errorf("read %+v, want %+v", got, tt.ev)
			}
		})
	}
}

func TestReaderSkipsBlankLines(t *testing.T) {
	got, err := readAll([]byte("\n  \n\t\n" + validLine + "\r\n\n" + validLine + "\n\n"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("read %d events, want 2", len(got))
	}
}

// brokenReader fails every read.
type brokenReader struct{ err error }

func (r brokenReader) Read([]byte) (int, error) { return 0, r.err }

func TestReaderWrapsReadErrors(t *testing.T) {
	broken := errors.New("broken pipe")

	_, err := NewReader(brokenReader{broken}).Next(context.Background())
	if !errors.Is(err, broken) {
		t.Errorf("error = %v, want it to wrap %v", err, broken)
	}
}

func TestReaderCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := NewReader(strings.NewReader(validLine)).Next(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func FuzzReader(f *testing.F) {
	f.Add([]byte(validLine + "\n"))
	f.Add([]byte("\n \n" + validLine + "\n" + validLine))
	f.Add([]byte(strings.Replace(validLine, `"ls"`, `{"b64":"//4="}`, 1)))
	f.Add([]byte(strings.Replace(validLine, `"ls"`, `null`, 1)))
	f.Add([]byte(strings.Replace(validLine, `05Z`, `05.123456789+05:30`, 1)))
	f.Add([]byte("{}"))
	for _, ev := range []domain.Event{credsEvent(), codeEvent(), helpersEvent("/sbin/modprobe", ""), refusedEvent(), moduleEvent(), memoryModuleEvent(), bpfEvent(), accountEvent(), linkEvent()} {
		var buf bytes.Buffer
		if err := NewWriter(&buf).Emit(ev); err != nil {
			f.Fatalf("Emit: %v", err)
		}
		f.Add(buf.Bytes())
	}
	for _, fds := range [][]domain.Descriptor{{regularFD, dirFD, linkFD}, {blockFD, mappedFD, bareFD}} {
		var buf bytes.Buffer
		if err := NewWriter(&buf).Emit(withStdio(forkEvent("sh"), fds...)); err != nil {
			f.Fatalf("Emit: %v", err)
		}
		f.Add(buf.Bytes())
	}
	for _, address := range []string{`[fe80::1%\u001b]:80`, `[0:0:0:0:0:0:0:1]:80`, "127.0.0.1:080"} {
		object := `{"dev":9,"ino":1,"mode":49663,"fs":1,"flags":2,"sock":{"family":10,"type":1,"state":1,"local":"` + address + `"}}`
		f.Add([]byte(strings.Replace(validLine, `[null,`, `[`+object+`,`, 1)))
	}
	for _, p := range pinned() {
		f.Add([]byte(p.line + "\n"))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		events, _ := readAll(data)
		for _, ev := range events {
			var buf bytes.Buffer
			if err := NewWriter(&buf).Emit(ev); err != nil {
				t.Fatalf("cannot re-encode %+v: %v", ev, err)
			}
			assertPrintable(t, buf.Bytes())
			// Every accepted line is the canonical one, so the event must be
			// found in the input exactly as the writer spells it.
			if !bytes.Contains(data, bytes.TrimSuffix(buf.Bytes(), []byte("\n"))) {
				t.Fatalf("accepted an event whose canonical line %q is not in the input", buf.String())
			}
			again, err := readAll(buf.Bytes())
			if err != nil {
				t.Fatalf("cannot parse %q again: %v", buf.String(), err)
			}
			if len(again) != 1 || !reflect.DeepEqual(again[0], ev) {
				t.Fatalf("round trip changed the event: %+v, then %+v", ev, again)
			}
		}
	})
}
