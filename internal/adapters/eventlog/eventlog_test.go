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
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// validLine is a complete recorded event.
const validLine = `{"v":2,"kind":"exec","boot_ns":1,"time":"2026-01-02T03:04:05Z",` +
	`"exec":{"proc":{"pid":2,"start_ns":3},"parent":{"pid":4,"start_ns":5},"uid":6,"euid":7,"comm":"ls",` +
	`"exe":{"dev":8,"ino":9},"cgroup_id":10,"mnt_ns":11,"pid_ns":12,` +
	`"filename":"/bin/ls","args":["ls","-l"],"exe_owner":0,"exe_mode":33261}}`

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
		CgroupID: 77,
		MntNS:    4026531841,
		PidNS:    4026531836,
	}
}

// execEvent returns an exec event with the given strings.
func execEvent(comm, filename string, args ...string) domain.Event {
	ev := event(domain.KindExec)
	ev.Exec = &domain.Exec{Process: process(comm), Filename: filename, Args: args, ExeOwner: 33, ExeMode: 0o104755}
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
	cutPath := cgroupEvent("/a")
	cutPath.Cgroup.PathTruncated = true
	cutPath.Cgroup.Existing = true

	tests := []struct {
		name     string
		ev       domain.Event
		contains []string
	}{
		{name: "exec", ev: execEvent("ls", "/bin/ls", "ls", "-l"), contains: []string{`"args":["ls","-l"]`}},
		{name: "truncated exec", ev: truncated, contains: []string{`"filename_truncated":true`, `"args_truncated":true`}},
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
		{name: "fork", ev: forkEvent("sh")},
		{name: "hostile fork", ev: forkEvent(hostile)},
		{name: "fork that is not UTF-8", ev: forkEvent(notUTF8)},
		{name: "exit", ev: exitEvent()},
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
	}{
		{name: "exec without payload", ev: event(domain.KindExec), is: errNoPayload},
		{name: "fork without payload", ev: event(domain.KindFork), is: errNoPayload},
		{name: "exit without payload", ev: event(domain.KindExit), is: errNoPayload},
		{name: "snapshot without payload", ev: event(domain.KindSnapshot), is: errNoPayload},
		{name: "cgroup without payload", ev: event(domain.KindCgroup), is: errNoPayload},
		{name: "cgroup_gone without payload", ev: event(domain.KindCgroupGone), is: errNoPayload},
		{name: "loss without payload", ev: event(domain.KindLoss), is: errNoPayload},
		{name: "loss without a map", ev: lossEvent(nil), is: errNoPayload},
		{name: "loss with an empty map", ev: lossEvent(map[domain.Kind]uint64{}), is: errNoPayload},
		{name: "unknown kind", ev: domain.Event{Kind: 200}},
		{name: "loss of an unknown kind", ev: lossEvent(map[domain.Kind]uint64{domain.KindExec: 1, 200: 1})},
		{name: "no kind", ev: domain.Event{}},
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
		return `{"v":2,"kind":"` + kind + `","boot_ns":1,"time":"2026-01-02T03:04:05Z"` + payloads + `}`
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
		{name: "unknown field", line: replace(`"v":2`, `"v":2,"extra":true`), want: "unknown field"},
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
		{name: "later version", line: replace(`"v":2`, `"v":3`), want: "version 3 is not supported"},
		{name: "missing version", line: replace(`"v":2,`, ``), want: "version 0 is not supported"},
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
		{name: "space between tokens", line: replace(`"v":2`, `"v": 2`), want: "not in canonical form"},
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
	const where = `"exe":{"dev":8,"ino":900},"cgroup_id":77,"mnt_ns":4026531841,"pid_ns":4026531836`

	exec := execEvent("a\tb\n\x00\x7f", "/tmp/\x1b[2J\r\b\f\"\\<&>\u00e9\u009b\u2028\u202e\U0001f600",
		"sh", "", "\xff\xfe")
	exec.Exec.FilenameTruncated = true
	exec.Exec.ArgsTruncated = true
	fork := forkEvent("kworker")
	fork.Fork.KernelThread = true
	snapshot := snapshotEvent("init", "/sbin/\u00e9")
	cgroup := cgroupEvent("/a\n")
	cgroup.Cgroup.PathTruncated = true
	cgroup.Cgroup.Existing = true
	loss := lossEvent(map[domain.Kind]uint64{
		domain.KindFork: 2, domain.KindExec: 1, domain.KindCgroupGone: 4, domain.KindCgroup: 3, domain.KindExit: 5,
	})

	return []struct {
		name string
		ev   domain.Event
		line string
	}{
		{
			name: "exec",
			ev:   exec,
			line: `{"v":2,"kind":"exec",` + head + `"exec":{` + who + `"comm":"a\tb\n\u0000\u007f",` + where + `,` +
				`"filename":"/tmp/\u001b[2J\r\u0008\u000c\"\\<&>\u00e9\u009b\u2028\u202e\ud83d\ude00",` +
				`"filename_truncated":true,"args":["sh","",{"b64":"//4="}],"args_truncated":true,` +
				`"exe_owner":33,"exe_mode":35309}}`,
		},
		{
			name: "fork",
			ev:   fork,
			line: `{"v":2,"kind":"fork",` + head + `"fork":{` + who + `"comm":"kworker",` +
				`"exe":{"dev":8,"ino":900},"kernel_thread":true,"cgroup_id":77,"mnt_ns":4026531841,"pid_ns":4026531836}}`,
		},
		{
			name: "exit",
			ev:   exitEvent(),
			line: `{"v":2,"kind":"exit",` + head + `"exit":{"proc":{"pid":42,"start_ns":1000},"code":777}}`,
		},
		{
			name: "snapshot",
			ev:   snapshot,
			line: `{"v":2,"kind":"snapshot",` + head + `"snapshot":{` + who + `"comm":"init",` + where + `,` +
				`"exe_path":"/sbin/\u00e9"}}`,
		},
		{
			name: "cgroup",
			ev:   cgroup,
			line: `{"v":2,"kind":"cgroup",` + head +
				`"cgroup":{"id":5150,"path":"/a\n","path_truncated":true,"existing":true}}`,
		},
		{
			name: "cgroup_gone",
			ev:   cgroupGoneEvent(),
			line: `{"v":2,"kind":"cgroup_gone",` + head + `"cgroup_gone":{"id":5150}}`,
		},
		{
			name: "loss",
			ev:   loss,
			line: `{"v":2,"kind":"loss",` + head + `"loss":{"cgroup":3,"cgroup_gone":4,"exec":1,"exit":5,"fork":2}}`,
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
