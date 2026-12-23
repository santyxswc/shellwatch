//go:build linux && amd64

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
		CgroupId: 77,
		Uid:      1000,
		Euid:     1001,
		MntNs:    4026531841,
		PidNs:    4026531836,
		Flags:    flags,
	}
	fill(task.Comm[:], comm)
	return task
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
		KernelThread: kernelThread,
		CgroupID:     77,
		MntNS:        4026531841,
		PidNS:        4026531836,
	}
}

// wireExec returns an exec record with the given argument area, all of which is
// marked as used.
func wireExec(filename, args string, flags uint32) shellwatchSwExecEvent {
	rec := shellwatchSwExecEvent{
		Hdr:      wireHdr(shellwatchSwEventKindSW_EVENT_EXEC),
		Task:     wireTask("ls", 0),
		ExeOwner: 33,
		ExeMode:  0o104755,
		Flags:    flags,
		ArgsLen:  uint32(len(args)), //nolint:gosec // test arguments are short
	}
	fill(rec.Filename[:], filename)
	fill(rec.Args[:], args)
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
		ExeOwner:          33,
		ExeMode:           0o104755,
	}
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
		{
			name: "exec with unrelated flag bits",
			raw:  exec(^uint32(execFilenameTruncated | execArgsTruncated)),
			want: wantExec("/bin/ls", args, false, false),
		},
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
			text: "unknown record kind 6",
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
	)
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

	f.Fuzz(func(t *testing.T, raw []byte) {
		if ev, err := decode(raw, testClock); err == nil {
			checkDecoded(t, ev)
		}
		if ev, err := decodeSnapshot(raw, testClock); err == nil {
			checkDecoded(t, ev)
		}
	})
}
