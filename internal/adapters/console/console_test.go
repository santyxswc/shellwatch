/*
 * @file console_test.go
 * @brief Tests of the text output: the exact line, and that strings from the monitored system cannot reach the
 *        terminal unescaped.
 * @author Santiago Caicedo
 */

package console

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// testZone is a fixed time zone, five hours behind UTC.
var testZone = time.FixedZone("test", -5*3600)

// event returns an event of a kind without its payload.
func event(kind domain.Kind) domain.Event {
	return domain.Event{Kind: kind, Time: time.Date(2026, 1, 2, 13, 4, 5, 123456789, time.UTC)}
}

// processNamed returns the facts about a process with the given name.
func processNamed(comm string) domain.Process {
	return domain.Process{
		Key:    domain.ProcKey{PID: 42},
		Parent: domain.ProcKey{PID: 7},
		UID:    1000,
		EUID:   0,
		Comm:   comm,
	}
}

// execEvent returns an exec event with the given strings.
func execEvent(comm, filename string, args ...string) domain.Event {
	ev := event(domain.KindExec)
	ev.Exec = &domain.Exec{Process: processNamed(comm), Filename: filename, Args: args}
	return ev
}

// forkEvent returns a fork event.
func forkEvent(comm string) domain.Event {
	ev := event(domain.KindFork)
	ev.Fork = &domain.Fork{Process: processNamed(comm)}
	return ev
}

// exitEvent returns an exit event with the given wait status.
func exitEvent(code uint32) domain.Event {
	ev := event(domain.KindExit)
	ev.Exit = &domain.Exit{Proc: domain.ProcKey{PID: 42}, Code: code}
	return ev
}

// snapshotEvent returns a snapshot event with the given strings.
func snapshotEvent(comm, exePath string) domain.Event {
	ev := event(domain.KindSnapshot)
	ev.Snapshot = &domain.Snapshot{Process: processNamed(comm), ExePath: exePath}
	return ev
}

// cgroupEvent returns the event of a control group.
func cgroupEvent(path string, existing, truncated bool) domain.Event {
	ev := event(domain.KindCgroup)
	ev.Cgroup = &domain.Cgroup{ID: 5150, Path: path, Existing: existing, PathTruncated: truncated}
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

// holdingsEvent returns the answer to a question.
func holdingsEvent(h *domain.Holdings) domain.Event {
	ev := event(domain.KindHoldings)
	ev.Holdings = h
	return ev
}

// credsEvent returns the change of the credentials of a process from those of
// an ordinary user to what the given function makes of them.
func credsEvent(inExec bool, change func(*domain.Cred)) domain.Event {
	old := domain.Cred{
		UID: 1000, EUID: 1000, SUID: 1000, FSUID: 1000,
		GID: 1000, EGID: 1000, SGID: 1000, FSGID: 1000,
	}
	after := old
	change(&after)
	ev := event(domain.KindCreds)
	ev.Creds = &domain.Creds{Process: processNamed("su"), Old: old, New: after, InExec: inExec}
	return ev
}

// atLevel puts the old credentials of a change in a user namespace that deep.
func atLevel(ev domain.Event, level uint32) domain.Event {
	ev.Creds.Old.UserNSLevel = level
	return ev
}

// asFound marks a change of credentials as one that nobody installed.
func asFound(ev domain.Event, found, inPlace bool) domain.Event {
	ev.Creds.Found, ev.Creds.InPlace = found, inPlace
	return ev
}

// codeEvent returns a file of code of a user that a process is going to run.
func codeEvent(path string, truncated bool, mode uint32) domain.Event {
	ev := event(domain.KindCode)
	ev.Code = &domain.Code{
		Process: processNamed("su"), Owner: 1000, Group: 1001, Mode: mode, Path: path, PathTruncated: truncated,
	}
	return ev
}

// refusedEvent returns an execution that was refused.
func refusedEvent(file, name string, byFile, byAsker bool) domain.Event {
	ev := event(domain.KindRefused)
	ev.Refused = &domain.Refused{Process: processNamed("nc"), Filename: file, Name: name, Asker: "nc", ByFile: byFile, ByAsker: byAsker}
	return ev
}

// during marks a file of code as one of an execution: asked for, or mapped by
// the kernel.
func during(ev domain.Event, executed, inExec bool) domain.Event {
	ev.Code.Executed, ev.Code.InExec = executed, inExec
	return ev
}

// helpersEvent returns what the kernel is set up to start.
func helpersEvent(paths ...string) domain.Event {
	ev := event(domain.KindHelpers)
	ev.Helpers = &domain.Helpers{Paths: paths}
	return ev
}

// ofProgram names the program of a change of credentials.
func ofProgram(ev domain.Event, path string, truncated bool) domain.Event {
	ev.Creds.ProgramPath, ev.Creds.ProgramPathTruncated = path, truncated
	return ev
}

// oneOfEachKind returns a printable event of every kind.
func oneOfEachKind() []domain.Event {
	return []domain.Event{
		execEvent("ls", "/bin/ls", "ls"),
		forkEvent("sh"),
		exitEvent(0),
		snapshotEvent("init", "/sbin/init"),
		cgroupEvent("/a", false, false),
		cgroupGoneEvent(),
		lossEvent(map[domain.Kind]uint64{domain.KindExec: 1}),
		holdingsEvent(&domain.Holdings{}),
		credsEvent(false, func(c *domain.Cred) { c.EUID = 0 }),
		codeEvent("/tmp/evil.so", false, 0o100755),
		helpersEvent("/sbin/modprobe"),
		refusedEvent("/bin/sh", "sh", true, false),
	}
}

func TestEmitLine(t *testing.T) {
	const (
		at  = "08:04:05.123456 "
		who = "pid=42 ppid=7 uid=1000 euid=0 "
	)
	cutName := execEvent("ls", "/bin/l", "ls")
	cutName.Exec.FilenameTruncated = true
	cutArgs := execEvent("ls", "/bin/ls", "ls", "-")
	cutArgs.Exec.ArgsTruncated = true
	linked := execEvent("worker", "/tmp/worker", "worker")
	linked.Exec.ExeName = "bash"
	script := execEvent("job", "/tmp/job", "/bin/bash", "/tmp/job")
	script.Exec.ExeName = "bash"
	ownName := execEvent("ls", "/bin/ls", "ls")
	ownName.Exec.ExeName = "ls"
	relative := execEvent("x", "x", "x")
	relative.Exec.ExeName = "x"
	strange := execEvent("worker", "/tmp/worker", "worker")
	strange.Exec.ExeName = "a b\x1b\"\n"
	cutLink := execEvent("worker", "/tmp/wor", "worker")
	cutLink.Exec.FilenameTruncated, cutLink.Exec.ExeName = true, "bash"
	kernelThread := snapshotEvent("kthreadd", "")
	kernelThread.Snapshot.KernelThread = true
	withArgs := snapshotEvent("bash", "/bin/bash")
	withArgs.Snapshot.Args = []string{"-bash", "a b", "\x1b"}
	cutSnapshot := snapshotEvent("bash", "/bin/bash")
	cutSnapshot.Snapshot.Args, cutSnapshot.Snapshot.ArgsTruncated = []string{"bash"}, true

	byKernel := execEvent("modprobe", "/sbin/modprobe", "-q")
	byKernel.Exec.Helper = true

	tests := []struct {
		name string
		ev   domain.Event
		want string
	}{
		{
			name: "exec",
			ev:   execEvent("ls", "/bin/ls", "ls", "-l", ""),
			want: at + "exec " + who + `comm="ls" file="/bin/ls" args=["ls" "-l" ""] stdio=[- - -]`,
		},
		{
			name: "exec by the kernel itself",
			ev:   byKernel,
			want: at + "exec " + who + `comm="modprobe" file="/sbin/modprobe" args=["-q"] by=kernel stdio=[- - -]`,
		},
		{name: "exec without arguments", ev: execEvent("ls", "/bin/ls"), want: at + "exec " + who + `comm="ls" file="/bin/ls" args=[] stdio=[- - -]`},
		{
			name: "exec through a link",
			ev:   linked,
			want: at + "exec " + who + `comm="worker" file="/tmp/worker" image="bash" args=["worker"] stdio=[- - -]`,
		},
		{
			name: "exec of a script",
			ev:   script,
			want: at + "exec " + who + `comm="job" file="/tmp/job" image="bash" args=["/bin/bash" "/tmp/job"] stdio=[- - -]`,
		},
		{
			name: "exec of a file under its own name",
			ev:   ownName,
			want: at + "exec " + who + `comm="ls" file="/bin/ls" args=["ls"] stdio=[- - -]`,
		},
		{
			name: "exec of a file by its bare name",
			ev:   relative,
			want: at + "exec " + who + `comm="x" file="x" args=["x"] stdio=[- - -]`,
		},
		{
			name: "image name that has to be escaped",
			ev:   strange,
			want: at + "exec " + who + `comm="worker" file="/tmp/worker" image="a b\x1b\"\n" args=["worker"] stdio=[- - -]`,
		},
		{
			name: "cut filename with an image",
			ev:   cutLink,
			want: at + "exec " + who + `comm="worker" file="/tmp/wor" (truncated) image="bash" args=["worker"] stdio=[- - -]`,
		},
		{name: "cut filename", ev: cutName, want: at + "exec " + who + `comm="ls" file="/bin/l" (truncated) args=["ls"] stdio=[- - -]`},
		{name: "cut arguments", ev: cutArgs, want: at + "exec " + who + `comm="ls" file="/bin/ls" args=["ls" "-"] (truncated) stdio=[- - -]`},
		{name: "fork", ev: forkEvent("sh"), want: at + "fork " + who + `comm="sh" stdio=[- - -]`},
		{name: "exit by status", ev: exitEvent(3 << 8), want: at + "exit pid=42 status=3"},
		{name: "clean exit", ev: exitEvent(0), want: at + "exit pid=42 status=0"},
		{name: "exit by signal", ev: exitEvent(9), want: at + "exit pid=42 signal=9"},
		{name: "exit by signal with a core dump", ev: exitEvent(0x80 | 11), want: at + "exit pid=42 signal=11"},
		{
			name: "snapshot",
			ev:   snapshotEvent("init", "/sbin/init"),
			want: at + "snapshot " + who + `comm="init" exe="/sbin/init" stdio=[- - -]`,
		},
		{
			name: "snapshot with arguments",
			ev:   withArgs,
			want: at + "snapshot " + who + `comm="bash" exe="/bin/bash" args=["-bash" "a b" "\x1b"] stdio=[- - -]`,
		},
		{
			name: "snapshot with cut arguments",
			ev:   cutSnapshot,
			want: at + "snapshot " + who + `comm="bash" exe="/bin/bash" args=["bash"] (truncated) stdio=[- - -]`,
		},
		{name: "snapshot without a path", ev: snapshotEvent("init", ""), want: at + "snapshot " + who + `comm="init" exe="" stdio=[- - -]`},
		{name: "snapshot of a kernel thread", ev: kernelThread, want: at + "snapshot " + who + `comm="kthreadd" kernel-thread`},
		{name: "new cgroup", ev: cgroupEvent("/a/b", false, false), want: at + `cgroup id=5150 path="/a/b"`},
		{name: "existing cgroup", ev: cgroupEvent("/", true, false), want: at + `cgroup id=5150 path="/" existing`},
		{name: "cut cgroup path", ev: cgroupEvent("/a", false, true), want: at + `cgroup id=5150 path="/a" (truncated)`},
		{
			name: "cut path of an existing cgroup",
			ev:   cgroupEvent("/a", true, true),
			want: at + `cgroup id=5150 path="/a" (truncated) existing`,
		},
		{name: "removed cgroup", ev: cgroupGoneEvent(), want: at + "cgroup_gone id=5150"},
		{
			name: "loss",
			ev: lossEvent(map[domain.Kind]uint64{
				domain.KindFork: 2, domain.KindExit: 5, domain.KindExec: 1,
				domain.KindCgroupGone: 4, domain.KindCgroup: 3,
			}),
			want: at + "loss events were lost: cgroup=3 cgroup_gone=4 exec=1 exit=5 fork=2",
		},
		{
			name: "answer about who holds what",
			ev:   holdingsEvent(&domain.Holdings{Files: make([]domain.FileID, 2), Procs: make([]domain.ProcKey, 1), Held: make([]domain.Holding, 3)}),
			want: at + "holdings asked=2 file(s), 1 process(es) found=3 open file(s)",
		},
		{
			name: "answer that is not all there was",
			ev:   holdingsEvent(&domain.Holdings{Files: make([]domain.FileID, 1), Truncated: true}),
			want: at + "holdings asked=1 file(s), 0 process(es) found=0 open file(s) (truncated)",
		},
		{
			name: "set-user-ID execution",
			ev: credsEvent(true, func(c *domain.Cred) {
				c.EUID, c.SUID, c.FSUID = 0, 0, 0
				c.Effective, c.Permitted = 1<<41-1, 1<<41-1
			}),
			want: at + "creds " + who + `comm="su" ids=[euid=1000->0 suid=1000->0 fsuid=1000->0] gained=[41 capabilities] during=exec`,
		},
		{
			name: "every id",
			ev: credsEvent(false, func(c *domain.Cred) {
				c.UID, c.EUID, c.SUID, c.FSUID, c.GID, c.EGID, c.SGID, c.FSGID = 0, 1, 2, 3, 4, 5, 6, 7
			}),
			want: at + "creds " + who + `comm="su" ids=[uid=1000->0 euid=1000->1 suid=1000->2 fsuid=1000->3 ` +
				`gid=1000->4 egid=1000->5 sgid=1000->6 fsgid=1000->7]`,
		},
		{
			name: "capabilities by name",
			ev:   credsEvent(false, func(c *domain.Cred) { c.Effective, c.Permitted = 1<<7, 1<<21 }),
			want: at + "creds " + who + `comm="su" gained=[cap_setuid cap_sys_admin]`,
		},
		{
			name: "six capabilities",
			ev:   credsEvent(false, func(c *domain.Cred) { c.Permitted = 0x3f }),
			want: at + "creds " + who + `comm="su" gained=[cap_chown cap_dac_override cap_dac_read_search cap_fowner cap_fsetid cap_kill]`,
		},
		{
			name: "seven capabilities",
			ev:   credsEvent(false, func(c *domain.Cred) { c.Permitted = 0x7f }),
			want: at + "creds " + who + `comm="su" gained=[7 capabilities]`,
		},
		{
			name: "a namespace of its own",
			ev:   credsEvent(false, func(c *domain.Cred) { c.UserNSLevel, c.Effective = 2, 1<<41-1 }),
			want: at + "creds " + who + `comm="su" userns_level=0->2`,
		},
		{
			name: "a change within the same namespace of its own",
			ev:   atLevel(credsEvent(false, func(c *domain.Cred) { c.UserNSLevel, c.EUID, c.Effective = 2, 0, 1<<41-1 }), 2),
			want: at + "creds " + who + `comm="su" ids=[euid=1000->0] userns_level=2`,
		},
		{
			name: "up to another namespace of its own",
			ev:   atLevel(credsEvent(false, func(c *domain.Cred) { c.UserNSLevel, c.Effective = 1, 1<<41-1 }), 2),
			want: at + "creds " + who + `comm="su" userns_level=2->1`,
		},
		{
			name: "out of a namespace with what it held there",
			ev: func() domain.Event {
				ev := atLevel(credsEvent(false, func(c *domain.Cred) { c.Effective, c.Permitted = 1<<7, 1<<7 }), 1)
				ev.Creds.Old.Effective, ev.Creds.Old.Permitted = 1<<41-1, 1<<41-1
				return ev
			}(),
			want: at + "creds " + who + `comm="su" userns_level=1->0 gained=[cap_setuid]`,
		},
		{
			name: "out of a namespace with nothing",
			ev:   atLevel(credsEvent(false, func(*domain.Cred) {}), 1),
			want: at + "creds " + who + `comm="su" userns_level=1->0`,
		},
		{
			name: "credentials written over",
			ev:   asFound(credsEvent(false, func(c *domain.Cred) { c.EUID = 0 }), true, true),
			want: at + "creds " + who + `comm="su" ids=[euid=1000->0] found=written-over`,
		},
		{
			name: "credentials replaced",
			ev:   asFound(credsEvent(false, func(c *domain.Cred) { c.EUID = 0 }), true, false),
			want: at + "creds " + who + `comm="su" ids=[euid=1000->0] found=replaced`,
		},
		{
			name: "in place without having been found",
			ev:   asFound(credsEvent(false, func(*domain.Cred) {}), false, true),
			want: at + "creds " + who + `comm="su"`,
		},
		{
			name: "nothing that is shown",
			ev:   credsEvent(false, func(*domain.Cred) {}),
			want: at + "creds " + who + `comm="su"`,
		},
		{
			name: "refused for the file",
			ev:   refusedEvent("/bin/sh", "dash", true, false),
			want: at + "refused " + who + `comm="nc" refused="/bin/sh" image="dash" because=file stdio=[- - -]`,
		},
		{
			name: "refused for who asked, with a name that the path says",
			ev:   refusedEvent("/usr/bin/id", "id", false, true),
			want: at + "refused " + who + `comm="nc" refused="/usr/bin/id" because=asker stdio=[- - -]`,
		},
		{
			name: "refused for both, with a cut path of control characters",
			ev: func() domain.Event {
				ev := refusedEvent("/tmp/a\x1b[2J\n", "sh", true, true)
				ev.Refused.FilenameTruncated = true
				return ev
			}(),
			want: at + "refused " + who + `comm="nc" refused="/tmp/a\x1b[2J\n" (truncated) image="sh" because=file,asker stdio=[- - -]`,
		},
		{
			name: "code of a file of a user",
			ev:   codeEvent("/tmp/evil.so", false, 0o100755),
			want: at + "code " + who + `comm="su" code="/tmp/evil.so" owner=1000 group=1001 mode=0755`,
		},
		{
			name: "code of a path that was cut, with the special bits",
			ev:   codeEvent("lib/evil.so", true, 0o104757),
			want: at + "code " + who + `comm="su" code="lib/evil.so" (truncated) owner=1000 group=1001 mode=4757`,
		},
		{
			name: "code of a path with control characters",
			ev:   codeEvent("/tmp/a\x1b[2J\nb owner=0", false, 0o100007),
			want: at + "code " + who + `comm="su" code="/tmp/a\x1b[2J\nb owner=0" owner=1000 group=1001 mode=0007`,
		},
		{
			name: "code that is being executed",
			ev:   during(codeEvent("/tmp/evil.sh", false, 0o100755), true, false),
			want: at + "code " + who + `comm="su" code="/tmp/evil.sh" owner=1000 group=1001 mode=0755 during=exec`,
		},
		{
			name: "code of an execution that the kernel maps",
			ev:   during(codeEvent("lib/ld.so", true, 0o100755), false, true),
			want: at + "code " + who + `comm="su" code="lib/ld.so" (truncated) owner=1000 group=1001 mode=0755 during=exec`,
		},
		{
			name: "what the kernel starts",
			ev:   helpersEvent("/sbin/modprobe", "/opt/a b\x1b"),
			want: at + `helpers paths=["/sbin/modprobe" "/opt/a b\x1b"]`,
		},
		{name: "a kernel that starts nothing", ev: helpersEvent(), want: at + "helpers paths=[]"},
		{
			name: "an execution that names its program",
			ev:   ofProgram(credsEvent(true, func(c *domain.Cred) { c.EUID = 0 }), "/usr/bin/su\n", false),
			want: at + "creds " + who + `comm="su" ids=[euid=1000->0] during=exec program="/usr/bin/su\n"`,
		},
		{
			name: "a program path that was cut, of credentials found",
			ev:   asFound(ofProgram(credsEvent(true, func(c *domain.Cred) { c.EUID = 0 }), "bin/su", true), true, false),
			want: at + "creds " + who + `comm="su" ids=[euid=1000->0] during=exec program="bin/su" (truncated) found=replaced`,
		},
		{
			name: "code that the kernel starts",
			ev: func() domain.Event {
				ev := during(codeEvent("/tmp/evil", false, 0o100755), true, false)
				ev.Code.Helper = true
				return ev
			}(),
			want: at + "code " + who + `comm="su" code="/tmp/evil" owner=1000 group=1001 mode=0755 during=exec by=kernel`,
		},
		{name: "answer to a question about nothing", ev: holdingsEvent(&domain.Holdings{}), want: at + "holdings asked=nothing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Several turns, so that an order taken from a map would show.
			for range 20 {
				var buf bytes.Buffer
				if err := NewWriter(&buf, testZone).Emit(tt.ev); err != nil {
					t.Fatalf("Emit: %v", err)
				}
				if got, want := buf.String(), tt.want+"\n"; got != want {
					t.Fatalf("line = %q, want %q", got, want)
				}
			}
		})
	}
}

func TestOnly(t *testing.T) {
	tests := []struct {
		name  string
		kinds []domain.Kind
	}{
		{name: "nothing"},
		{name: "one kind", kinds: []domain.Kind{domain.KindExit}},
		{name: "several kinds", kinds: []domain.Kind{domain.KindExec, domain.KindLoss}},
		{name: "a repeated kind", kinds: []domain.Kind{domain.KindFork, domain.KindFork}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shown := make(map[domain.Kind]bool)
			for _, k := range tt.kinds {
				shown[k] = true
			}
			for _, ev := range oneOfEachKind() {
				var buf bytes.Buffer
				if err := NewWriter(&buf, time.UTC).Only(tt.kinds...).Emit(ev); err != nil {
					t.Fatalf("Emit %s: %v", ev.Kind, err)
				}
				if printed := buf.Len() != 0; printed != shown[ev.Kind] {
					t.Errorf("%s printed = %t, want %t (%q)", ev.Kind, printed, shown[ev.Kind], buf.String())
				}
			}
		})
	}
}

func TestOnlySkipsEventsItWouldNotPrint(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, time.UTC).Only(domain.KindExec)
	if err := w.Emit(event(domain.KindFork)); err != nil {
		t.Errorf("error = %v, want nil for a kind that is left out", err)
	}
	if buf.Len() != 0 {
		t.Errorf("output = %q, want nothing", buf.String())
	}
}

func TestEmitEscapesHostileStrings(t *testing.T) {
	values := []struct {
		name  string
		value string
		raw   string // what must not appear in the output
	}{
		{name: "ANSI escape sequence", value: "a\x1b[2J\x1b[31mb", raw: "\x1b"},
		{name: "newline", value: "a\n00:00:00 exec forged", raw: "\n00"},
		{name: "carriage return", value: "a\rforged", raw: "\r"},
		{name: "backspace and delete", value: "a\b\x7fb", raw: "\x7f"},
		{name: "C1 control", value: "a\u009b2Jb", raw: "\u009b"},
		{name: "line separator", value: "a\u2028b", raw: "\u2028"},
		{name: "invalid UTF-8", value: "a\xff\xfe\x9bb", raw: "\x9b"},
		{name: "right-to-left override", value: "a\u202egpj.exe", raw: "\u202e"},
	}
	fields := map[string]func(string) domain.Event{
		"comm of an exec":    func(v string) domain.Event { return execEvent(v, "/bin/ls", "ls") },
		"filename":           func(v string) domain.Event { return execEvent("ls", v, "ls") },
		"first argument":     func(v string) domain.Event { return execEvent("ls", "/bin/ls", v, "b", "c") },
		"middle argument":    func(v string) domain.Event { return execEvent("ls", "/bin/ls", "a", v, "c") },
		"last argument":      func(v string) domain.Event { return execEvent("ls", "/bin/ls", "a", "b", v) },
		"comm of a fork":     forkEvent,
		"comm of a snapshot": func(v string) domain.Event { return snapshotEvent(v, "/bin/ls") },
		"executable path":    func(v string) domain.Event { return snapshotEvent("ls", v) },
		"cgroup path":        func(v string) domain.Event { return cgroupEvent(v, true, true) },
		"comm of a kernel thread": func(v string) domain.Event {
			ev := snapshotEvent(v, "")
			ev.Snapshot.KernelThread = true
			return ev
		},
	}
	for _, tt := range values {
		for field, build := range fields {
			t.Run(tt.name+" in "+field, func(t *testing.T) {
				var buf bytes.Buffer
				if err := NewWriter(&buf, time.UTC).Emit(build(tt.value)); err != nil {
					t.Fatalf("Emit: %v", err)
				}
				got := buf.String()
				if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
					t.Fatalf("not exactly one line: %q", got)
				}
				body := strings.TrimSuffix(got, "\n")
				if strings.Contains(body, tt.raw) {
					t.Errorf("line %q contains the raw %q", body, tt.raw)
				}
				if !utf8.ValidString(body) {
					t.Errorf("line %q is not valid UTF-8", body)
				}
				if i := strings.IndexFunc(body, func(r rune) bool { return !unicode.IsPrint(r) }); i >= 0 {
					t.Errorf("line %q holds a character that is not printable at byte %d", body, i)
				}
			})
		}
	}
}

// failingWriter refuses every write.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestEmitWrapsWriteErrors(t *testing.T) {
	broken := errors.New("closed pipe")
	if err := NewWriter(failingWriter{broken}, time.UTC).Emit(execEvent("ls", "/bin/ls")); !errors.Is(err, broken) {
		t.Errorf("error = %v, want %v", err, broken)
	}
}

func TestEmitRejects(t *testing.T) {
	tests := []struct {
		name string
		kind domain.Kind
	}{
		{name: "exec", kind: domain.KindExec},
		{name: "fork", kind: domain.KindFork},
		{name: "exit", kind: domain.KindExit},
		{name: "snapshot", kind: domain.KindSnapshot},
		{name: "cgroup", kind: domain.KindCgroup},
		{name: "cgroup_gone", kind: domain.KindCgroupGone},
		{name: "loss", kind: domain.KindLoss},
		{name: "unknown kind", kind: 200},
		{name: "no kind"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Without any payload, and with the payload of another kind.
			other := event(tt.kind)
			if tt.kind == domain.KindExit {
				other.Fork = &domain.Fork{}
			} else {
				other.Exit = &domain.Exit{}
			}
			for _, ev := range []domain.Event{event(tt.kind), other} {
				var buf bytes.Buffer
				if err := NewWriter(&buf, time.UTC).Emit(ev); !errors.Is(err, errNoPayload) {
					t.Errorf("error = %v, want errNoPayload", err)
				}
				if buf.Len() != 0 {
					t.Errorf("output = %q, want nothing", buf.String())
				}
			}
		})
	}
}
