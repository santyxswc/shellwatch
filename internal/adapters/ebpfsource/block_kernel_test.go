//go:build linux && (amd64 || arm64)

/*
 * @file block_kernel_test.go
 * @brief Tests against the running kernel of a source that refuses executions: what is refused, what is let
 *        through, and that a refusal reaches user space and becomes one alert. As in the tests of the first
 *        detection, the state is made with ordinary system calls and harmless programs.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/santyxswc/shellwatch/internal/adapters/config"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// refusing returns the options of a source that refuses, with the names of the
// shells that the engine has and the given programs let through.
func refusing(excepted ...domain.FileID) Options {
	return Options{Block: &Block{Shells: detect.NamedShells(), Excepted: excepted}}
}

// requireBlock ends the test on a kernel that cannot refuse an execution,
// after checking that a source asked to refuse does not start there and says
// why. A test of a refusal has nothing else to check on such a kernel.
func requireBlock(t *testing.T) {
	t.Helper()
	requireKernel(t)
	why := canBlock("/sys")
	if why == nil {
		return
	}
	src, err := Open(refusing())
	if err == nil {
		_ = src.Close()
		t.Fatalf("a source that refuses was opened on a kernel that cannot: %v", why)
	}
	if !errors.Is(err, ErrCannotBlock) {
		t.Fatalf("Open = %v, want it to say that this kernel cannot refuse an execution", err)
	}
	t.Skipf("nothing is refused here, and Open says so: %v", err)
}

// refusedStart starts a command that the kernel side is expected to refuse,
// and fails the test if it starts.
func refusedStart(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	err := cmd.Start()
	if err == nil {
		_ = cmd.Wait()
		t.Fatalf("%s started, want its execution refused", cmd.Path)
	}
	if !errors.Is(err, syscall.EPERM) {
		t.Fatalf("start %s: %v, want %v", cmd.Path, err, syscall.EPERM)
	}
}

// settle reads events until a process started now is over, so that all that
// was reported before is in the watcher.
func (w *watcher) settle() {
	w.t.Helper()
	w.untilExit(run(w.t, exec.Command(program(w.t, "true"))))
}

// onConnection returns a command with a connection as its three standard
// descriptors.
func onConnection(conn *os.File, name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = conn, conn, conn
	return cmd
}

func TestAKernelThatCannotRefuseSaysSo(t *testing.T) {
	requireKernel(t)
	why := canBlock("/sys")
	src, err := Open(refusing())
	if err == nil {
		defer src.Close() //nolint:errcheck // a source of the test
	}
	switch {
	case why == nil && err != nil:
		t.Fatalf("the BPF security module is active and Open failed: %v", err)
	case why != nil && !errors.Is(err, ErrCannotBlock):
		t.Fatalf("Open = %v on a kernel that cannot refuse (%v), want that error", err, why)
	case why != nil:
		t.Logf("this kernel cannot refuse an execution: %v", err)
	default:
		t.Log("this kernel can refuse an execution")
	}
	// Without being asked to refuse, the source starts on either.
	plain, err := Open(Options{})
	if err != nil {
		t.Fatalf("Open without refusing: %v", err)
	}
	if plain.objs.SwBlock != nil || plain.objs.SwBlockSpare != nil {
		t.Error("the programs that refuse were loaded without being asked for")
	}
	if err := plain.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestAShellStartedOnAConnectionIsRefused(t *testing.T) {
	requireBlock(t)
	client, _, _, remote := connected(t, "tcp4", "127.0.0.1:0")
	sh := program(t, "sh")

	// A script is the second case: the kernel asks about the script and then
	// about the shell that reads it.
	script := filepath.Join(t.TempDir(), "job")
	if err := os.WriteFile(script, []byte("#!"+sh+"\nexit 0\n"), 0o700); err != nil { //nolint:gosec // a script has to be executable
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cmd  *exec.Cmd
		file string
	}{
		{name: "the shell", cmd: onConnection(client, sh, "-c", "exit 0"), file: sh},
		{name: "a script that the shell reads", cmd: onConnection(client, script), file: script},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := watchWith(t, refusing(), nil)
			refusedStart(t, tt.cmd)
			w.settle()

			if len(w.refused) != 1 {
				t.Fatalf("%d refusal(s) reported, want 1: %+v", len(w.refused), w.refused)
			}
			r := w.refused[0]
			if !r.ByFile || r.ByAsker || r.Filename != tt.file || r.Name != nameOfFile(t, sh) {
				t.Errorf("refusal = file %q named %q, by file %t, by asker %t; want %q named %q, by file only",
					r.Filename, r.Name, r.ByFile, r.ByAsker, tt.file, nameOfFile(t, sh))
			}
			if r.Parent.PID != pidOf(os.Getpid()) || r.Asker != filepath.Base(os.Args[0]) {
				t.Errorf("asked by %q, a child of pid %d; want a child of this test, %q", r.Asker, r.Parent.PID, filepath.Base(os.Args[0]))
			}
			checkFile(t, "the file that was refused", r.File, sh)
			// The shell never ran.
			for _, e := range w.table.Lineage(r.Key) {
				if e.ExeName == r.Name {
					t.Errorf("the process runs %q after the refusal", e.ExeName)
				}
			}

			if len(w.alerts) != 1 {
				t.Fatalf("%d alert(s), want 1: %+v", len(w.alerts), w.alerts)
			}
			a := w.alerts[0]
			if a.Rule != detect.DirectShell || a.Change != detect.Opened || a.Severity != detect.SeverityCritical ||
				a.Trigger != domain.KindRefused || a.Refused != r || a.Refusals != 1 {
				t.Errorf("alert = rule %s, %s, %s, on %s, %d refusal(s); want R1, opened, critical, on refused, 1",
					a.Rule, a.Change, a.Severity, a.Trigger, a.Refusals)
			}
			if a.Process.Key != r.Key || a.Peer != remote {
				t.Errorf("alert about %+v towards %s, want %+v towards %s", a.Process.Key, a.Peer, r.Key, remote)
			}
			if n := len(a.Reasons); n != 3 || !strings.HasPrefix(a.Reasons[1], "the program it asked to run is named like a shell") ||
				a.Reasons[2] != "the execution was refused" {
				t.Errorf("reasons = %q", a.Reasons)
			}
			if got := w.engine.Stats().Refused; got != 1 {
				t.Errorf("%d execution(s) counted as refused, want 1", got)
			}
		})
	}
}

func TestTheSameShellRunsWhenNothingIsRefused(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	w := watch(t)

	pid := run(t, onConnection(client, program(t, "sh"), "-c", "exit 0"))
	w.untilExit(pid)

	a := w.one(pid)
	if a.Severity != detect.SeverityCritical || a.Trigger != domain.KindExec || a.Refused != nil || a.Refusals != 0 {
		t.Errorf("alert = %s on %s, refused %v; want critical on exec, nothing refused", a.Severity, a.Trigger, a.Refused)
	}
	if len(w.refused) != 0 {
		t.Errorf("%d refusal(s) from a source that does not refuse", len(w.refused))
	}
}

// selfServed has a shell take a connection as its standard input and output
// after it started, the way `exec 0<>/dev/tcp/...` does, and then run what is
// in rest. The shell gets the connection as descriptor 3 and a pipe as 4, and
// what it writes to the pipe is returned. Its errors go nowhere.
func selfServed(t *testing.T, conn *os.File, shell, rest string) (pid int, said string) {
	t.Helper()
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close() //nolint:errcheck // a pipe of the test
	cmd := exec.Command(shell, "-c", "exec 0<&3 1>&3 2>/dev/null; "+rest)
	cmd.ExtraFiles = []*os.File{conn, wr}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the shell: %v", err)
	}
	_ = wr.Close()
	out, _ := io.ReadAll(rd)
	_ = cmd.Wait()
	return cmd.Process.Pid, string(out)
}

func TestWhatAShellOnAConnectionRunsIsRefused(t *testing.T) {
	requireBlock(t)
	client, server, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	w := watchWith(t, refusing(), nil)

	// The shell had no connection when it started, so nothing was refused
	// then. It reads a line from the connection with a command of its own,
	// which nothing can refuse, and then tries a program.
	if _, err := io.WriteString(server, "hello\n"); err != nil {
		t.Fatal(err)
	}
	truePath := program(t, "true")
	pid, said := selfServed(t, client, program(t, "sh"), `read line; echo "$line" >&4; `+truePath+`; echo "$?" >&4`)
	w.untilExit(pid)

	// 126 is how a shell says that it could not execute a program.
	if said != "hello\n126\n" {
		t.Errorf("the shell said %q, want the line it read and then 126", said)
	}
	if len(w.refused) != 1 {
		t.Fatalf("%d refusal(s) reported, want 1: %+v", len(w.refused), w.refused)
	}
	r := w.refused[0]
	if r.ByFile || !r.ByAsker || r.Filename != truePath || r.Asker != nameOfFile(t, program(t, "sh")) {
		t.Errorf("refusal = file %q asked by %q, by file %t, by asker %t; want %q asked by the shell, by asker only",
			r.Filename, r.Asker, r.ByFile, r.ByAsker, truePath)
	}
	if r.Parent.PID != pidOf(pid) {
		t.Errorf("asked by a child of pid %d, want of the shell, %d", r.Parent.PID, pid)
	}

	// The copy of the shell that was to become the program is what the rule
	// fired on, as without refusing. The refusal is told once, in its incident.
	got := concerning(w, pid)
	if len(got) != 2 {
		t.Fatalf("%d alert(s), want 2: %+v", len(got), got)
	}
	first, second := got[0], got[1]
	if first.Change != detect.Opened || first.Severity != detect.SeverityCritical || first.Trigger != domain.KindFork || first.Refused != nil {
		t.Errorf("first alert = %s %s on %s, want opened critical on fork", first.Change, first.Severity, first.Trigger)
	}
	if second.Change != detect.Refused || second.Severity != detect.SeverityCritical || second.Incident != first.Incident ||
		second.Refused != r || second.Refusals != 1 || second.Process.Key != r.Key {
		t.Errorf("second alert = %s %s in incident %d with %d refusal(s), want refused critical in incident %d with 1",
			second.Change, second.Severity, second.Incident, second.Refusals, first.Incident)
	}
	if n := len(second.Reasons); n != 3 || !strings.HasPrefix(second.Reasons[1], "the program is named like a shell") ||
		second.Reasons[2] != "the execution was refused" {
		t.Errorf("reasons = %q", second.Reasons)
	}
}

func TestTheRefusalsOfOneShellAreToldOnce(t *testing.T) {
	requireBlock(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	w := watchWith(t, refusing(), nil)

	// A shell that took the connection is given three commands, and goes on
	// after each refusal.
	truePath := program(t, "true")
	pid, said := selfServed(t, client, program(t, "sh"), truePath+"; "+truePath+"; "+truePath+"; echo still here >&4")
	w.untilExit(pid)

	if said != "still here\n" {
		t.Errorf("the shell said %q, want it to go on after the refusals", said)
	}
	if len(w.refused) != 3 {
		t.Fatalf("%d refusal(s) reported, want 3", len(w.refused))
	}
	// Every command runs in a copy of the shell, and each copy on the
	// connection is an alert, as without refusing. That they are refused is
	// told once, for the first, and counted after that.
	got := concerning(w, pid)
	if len(got) != 4 {
		t.Fatalf("%d alert(s), want 4: %+v", len(got), got)
	}
	for i, want := range []detect.Change{detect.Opened, detect.Refused, detect.Opened, detect.Opened} {
		if got[i].Change != want || got[i].Severity != detect.SeverityCritical || (got[i].Refused != nil) != (want == detect.Refused) {
			t.Errorf("alert %d = %s %s, refused %v; want %s critical", i, got[i].Change, got[i].Severity, got[i].Refused, want)
		}
	}
	if s := w.engine.Stats(); s.Refused != 3 || s.Alerts != 4 || s.Opened != 3 {
		t.Errorf("%d refused, %d alert(s), %d incident(s); want 3, 4 and 3", s.Refused, s.Alerts, s.Opened)
	}
}

// scripted runs a script with a shell that has the connection as descriptor 3
// and a pipe to the test as descriptor 4. It returns the pid of the shell and
// what the script wrote to the pipe.
func scripted(t *testing.T, conn *os.File, shell []string, script string) (pid int, said string) {
	t.Helper()
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()                                                  //nolint:errcheck // a pipe of the test
	cmd := exec.Command(shell[0], append(shell[1:], "-c", script)...) //nolint:gosec // a shell of the machine and a script of the test
	cmd.ExtraFiles = []*os.File{conn, wr}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = wr.Close()
	out, _ := io.ReadAll(rd)
	if err := cmd.Wait(); err != nil {
		t.Errorf("the shell ended with %v", err)
	}
	return cmd.Process.Pid, string(out)
}

// A script that gives one program a connection as its input and output, as one
// that talks to a server through a program does. Whether the program runs
// depends on the shell that reads the script. Some create the copy of
// themselves first and give it the connection after: the copy was never a
// shell on a connection, and the program runs. Others, dash among them, take
// the connection themselves, create the copy and put their own descriptors
// back: the copy is created as a shell on a connection, which is what the
// detection calls critical and what is refused. The kernel side cannot tell
// that copy from the one of a shell that lives on the connection.
//
// So the test does not say what each shell does. It says what holds for all of
// them: the execution is refused when, and only when, the detection raised its
// critical alert at the creation of the process that asked.
func TestAProgramThatAShellPutsOnAConnectionIsRefusedOnlyIfItsCopyWasCritical(t *testing.T) {
	requireBlock(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	truePath := program(t, "true")
	resolved, err := config.Resolve(truePath)
	if err != nil {
		t.Fatal(err)
	}

	shells := []struct {
		name string
		args []string
		// unnamed is a shell that the kernel side does not know by the name of
		// its file, so nothing that it asks for is refused.
		unnamed bool
	}{
		{name: "bash"}, {name: "dash"}, {name: "zsh"}, {name: "mksh"}, {name: "ksh93"},
		{name: "busybox", args: []string{"sh"}, unnamed: true},
	}
	shapes := []struct{ name, script string }{
		{name: "one program", script: truePath + ` <&3 >&3; echo "$?" >&4`},
		{name: "the built-in that runs a program", script: `command ` + truePath + ` <&3 >&3; echo "$?" >&4`},
		{name: "a group of commands", script: `{ ` + truePath + `; } <&3 >&3; echo "$?" >&4`},
		{name: "a subshell", script: `(` + truePath + ` <&3 >&3); echo "$?" >&4`},
	}
	ran := 0
	for _, shell := range shells {
		path, err := exec.LookPath(shell.name)
		if err != nil {
			t.Logf("%s is not on this machine: not checked with it", shell.name)
			continue
		}
		ran++
		argv := append([]string{path}, shell.args...)
		for _, shape := range shapes {
			wasRefused := false
			t.Run(shell.name+"/"+shape.name, func(t *testing.T) {
				w := watchWith(t, refusing(), nil)
				pid, said := scripted(t, client, argv, shape.script)
				w.untilExit(pid)
				got := concerning(w, pid)

				// The alert at the creation of a copy of the shell that was
				// already on the connection.
				critical := map[domain.ProcKey]bool{}
				for _, a := range got {
					if a.Trigger == domain.KindFork && a.Severity == detect.SeverityCritical {
						critical[a.Process.Key] = true
					}
				}
				if shell.unnamed {
					if len(w.refused) != 0 || said != "0\n" {
						t.Errorf("the shell said %q with %d refusal(s), want 0 and none: the kernel side does not know this shell", said, len(w.refused))
					}
					t.Logf("not refused; %d critical alert(s) at the creation of a copy", len(critical))
					return
				}
				switch {
				case len(w.refused) == 0:
					if said != "0\n" || len(critical) != 0 {
						t.Errorf("the shell said %q and nothing was refused, with %d critical alert(s) at the creation of a copy; want 0 and none", said, len(critical))
					}
					// The detection says what it says without refusing: a
					// program that is not a shell, on a connection.
					if len(got) != 1 || got[0].Severity != detect.SeverityHigh || got[0].Trigger != domain.KindExec || got[0].Refused != nil {
						t.Errorf("alerts = %+v, want one of high severity on the execution", got)
					}
					t.Logf("not refused: the copy of the shell got the connection after it was created")
				default:
					if said == "0\n" {
						t.Errorf("the shell said %q with %d refusal(s), want an error", said, len(w.refused))
					}
					// A shell may try again in another copy of itself, and
					// that one is refused as well.
					for _, r := range w.refused {
						if !critical[r.Key] || !r.ByAsker || r.ByFile {
							t.Errorf("refused %+v, and the critical alerts at a creation are about %v; want the one that asked among them, refused for who asked", r, critical)
						}
					}
					told := false
					for _, a := range got {
						told = told || a.Refused != nil
					}
					if !told {
						t.Errorf("alerts = %+v, want one that says that the execution was refused", got)
					}
					t.Logf("refused %d time(s), and the script saw the status %q: the copy of the shell was created on the connection", len(w.refused), strings.TrimSpace(said))
					wasRefused = true
				}
			})
			if !wasRefused {
				continue
			}
			// The way out: the kernel side lets through a program that an
			// exception names. The alert about the copy of the shell stays.
			t.Run(shell.name+"/"+shape.name+"/with the program let through", func(t *testing.T) {
				w := watchWith(t, refusing(resolved.File), nil)
				pid, said := scripted(t, client, argv, shape.script)
				w.untilExit(pid)
				if said != "0\n" || len(w.refused) != 0 {
					t.Errorf("the shell said %q with %d refusal(s), want 0 and none", said, len(w.refused))
				}
				for _, a := range concerning(w, pid) {
					t.Logf("alert %s %s on %s about %s", a.Change, a.Severity, a.Trigger, a.Process.Comm)
				}
			})
		}
	}
	if ran == 0 {
		t.Skip("none of the shells is on this machine")
	}
}

// The shell took the connection and becomes the program, with no copy of it in
// between. No process is created on the connection, whatever the shell.
func TestAShellThatBecomesAProgramOnAConnectionIsNotRefused(t *testing.T) {
	requireBlock(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	sh, truePath := program(t, "sh"), program(t, "true")

	w := watchWith(t, refusing(), nil)
	pid, said := scripted(t, client, []string{sh}, `echo 0 >&4; exec 0<&3 1>&3; exec `+truePath)
	w.untilExit(pid)
	if said != "0\n" || len(w.refused) != 0 {
		t.Errorf("the shell said %q with %d refusal(s), want 0 and none", said, len(w.refused))
	}
	// The detection says what it says without refusing: a program that is not
	// a shell, on a connection.
	got := concerning(w, pid)
	if len(got) != 1 || got[0].Severity != detect.SeverityHigh || got[0].Trigger != domain.KindExec || got[0].Refused != nil {
		t.Errorf("alerts = %+v, want one of high severity on the execution", got)
	}
}

func TestWhatTheFirstDetectionDoesNotCallCriticalIsNotRefused(t *testing.T) {
	requireBlock(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	local, _ := bound(t, net.IPv4(127, 0, 0, 1))
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close() //nolint:errcheck // a file of the test
	sh := program(t, "sh")
	// Pipes that the test holds the other ends of: a shell that something
	// else would carry to the network, which is for the second detection.
	fromPipe, heldOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	heldIn, toPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{fromPipe, heldOut, heldIn, toPipe} {
		defer f.Close() //nolint:errcheck // a pipe of the test
	}
	// The shell under a name that says nothing, and a program that is not one
	// under the name of the binary that is many programs.
	worker, multi := copyOf(t, sh, "worker"), copyOf(t, program(t, "true"), "busybox")

	tests := []struct {
		name           string
		path           string
		in, out, errFD *os.File
		// want is the severity of the alert, or zero for none.
		want detect.Severity
	}{
		{name: "a program that is not a shell", path: program(t, "true"), in: client, out: client, errFD: client, want: detect.SeverityHigh},
		{name: "a shell that only reads", path: sh, in: client, out: null, errFD: null, want: detect.SeverityHigh},
		{name: "a shell that only writes", path: sh, in: null, out: client, errFD: client, want: detect.SeverityLow},
		{name: "a shell on a socket that only reaches this machine", path: sh, in: local, out: local, errFD: local},
		{name: "a shell on a socket of the machine itself", path: sh, in: localPair(t), out: null, errFD: null},
		{name: "a shell on a socket that listens", path: sh, in: listening(t), out: null, errFD: null},
		{name: "a shell between pipes", path: sh, in: fromPipe, out: toPipe, errFD: toPipe},
		{name: "a copy of the shell under another name", path: worker, in: client, out: client, errFD: client, want: detect.SeverityHigh},
		{name: "a file called like the binary that is many programs", path: multi, in: client, out: client, errFD: client, want: detect.SeverityCritical},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := watchWith(t, refusing(), nil)
			cmd := exec.Command(tt.path)
			if tt.path == sh || tt.path == worker {
				cmd.Args = append(cmd.Args, "-c", "exit 0")
			}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = tt.in, tt.out, tt.errFD
			if err := cmd.Start(); err != nil {
				t.Fatalf("start: %v, want it to run", err)
			}
			pid := cmd.Process.Pid
			if err := cmd.Wait(); err != nil {
				t.Errorf("the program ended with %v, want it to run to its end", err)
			}
			w.untilExit(pid)

			if len(w.refused) != 0 {
				t.Errorf("%d refusal(s), want none: %+v", len(w.refused), w.refused[0])
			}
			got := w.about(pid)
			switch {
			case tt.want == 0 && len(got) != 0:
				t.Errorf("%d alert(s), want none: %+v", len(got), got)
			case tt.want != 0 && (len(got) != 1 || got[0].Severity != tt.want || got[0].Refused != nil):
				t.Errorf("alerts = %+v, want one of severity %s that refuses nothing", got, tt.want)
			}
		})
	}
}

func TestAProgramNamedByAnExceptionIsNotRefused(t *testing.T) {
	requireBlock(t)
	client, server, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	from := launcher(t)
	sh := program(t, "sh")
	except := exceptions(t, expected("sh-under-the-launcher", sh, from))
	files := except.Files(detect.DirectShell)
	if want, err := config.Resolve(sh); err != nil || len(files) != 1 || files[0] != want.File {
		t.Fatalf("the exceptions name %+v, want the shell alone (%v)", files, err)
	}

	t.Run("where the exception expects it", func(t *testing.T) {
		w := watchWith(t, refusing(files...), except)
		// The shell reads its commands from the connection.
		if _, err := io.WriteString(server, "exit 0\n"); err != nil {
			t.Fatal(err)
		}
		pid := launch(t, w, from, client, "sh")
		w.settle()

		if len(w.refused) != 0 || len(below(w, pid)) != 0 {
			t.Errorf("%d refusal(s) and %d alert(s) below the launcher, want none", len(w.refused), len(below(w, pid)))
		}
		if hits := except.Hits(); hits[0].Count == 0 {
			t.Error("the shell did not run: the exception never applied")
		}
	})

	t.Run("anywhere else it runs too, and the alert is raised", func(t *testing.T) {
		// The kernel side knows the program and not where it is expected, so
		// it lets it through. The engine knows, and says what it always says.
		w := watchWith(t, refusing(files...), except)
		pid := run(t, onConnection(client, sh, "-c", "exit 0"))
		w.untilExit(pid)

		a := w.one(pid)
		if a.Severity != detect.SeverityCritical || a.Trigger != domain.KindExec || a.Refused != nil || len(w.refused) != 0 {
			t.Errorf("alert = %s on %s, %d refusal(s); want critical on exec and nothing refused", a.Severity, a.Trigger, len(w.refused))
		}
	})

	t.Run("what a shell named by an exception runs", func(t *testing.T) {
		w := watchWith(t, refusing(files...), except)
		pid, said := selfServed(t, client, sh, program(t, "true")+`; echo "$?" >&4`)
		w.untilExit(pid)
		if said != "0\n" || len(w.refused) != 0 {
			t.Errorf("the shell said %q with %d refusal(s), want 0 and none", said, len(w.refused))
		}
	})
}

func TestARefusalNeedsOneOfTheTwoCopiesOfItsHook(t *testing.T) {
	requireBlock(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	copies := func(s *Source) [2]*ebpf.Program { return [2]*ebpf.Program{s.objs.SwBlock, s.objs.SwBlockSpare} }

	for name, off := range map[string][]int{"both": nil, "the spare": {0}, "the first": {1}} {
		t.Run("with "+name, func(t *testing.T) {
			w := watchWith(t, refusing(), nil)
			for _, n := range off {
				detach(t, w.src, copies(w.src)[n])
			}
			refusedStart(t, onConnection(client, program(t, "sh"), "-c", "exit 0"))
			w.settle()
			if len(w.refused) != 1 || len(w.alerts) != 1 {
				t.Errorf("%d refusal(s) and %d alert(s), want 1 and 1", len(w.refused), len(w.alerts))
			}
		})
	}

	// The same for the two that note down a copy of a shell on a connection.
	born := func(s *Source) [2]*ebpf.Program {
		return [2]*ebpf.Program{s.objs.SwBlockBornAt, s.objs.SwBlockBornSpare}
	}
	for name, off := range map[string][]int{"the spare": {0}, "the first": {1}, "none": {0, 1}} {
		t.Run("a copy of a shell noted down with "+name, func(t *testing.T) {
			w := watchWith(t, refusing(), nil)
			for _, n := range off {
				detach(t, w.src, born(w.src)[n])
			}
			pid, said := selfServed(t, client, program(t, "sh"), program(t, "true")+`; echo "$?" >&4`)
			w.untilExit(pid)
			// Noted down by neither, the copy is let run the program, and the
			// alert about it is the one there is without refusing.
			want, refused := "126\n", 1
			if len(off) == 2 {
				want, refused = "0\n", 0
			}
			if said != want || len(w.refused) != refused {
				t.Errorf("the shell said %q with %d refusal(s), want %q and %d", said, len(w.refused), want, refused)
			}
			if got := concerning(w, pid); len(got) == 0 || got[0].Severity != detect.SeverityCritical || got[0].Trigger != domain.KindFork {
				t.Errorf("alerts = %+v, want a critical one on the creation of the copy", got)
			}
		})
	}

	t.Run("with none the shell runs and the alert says nothing of a refusal", func(t *testing.T) {
		w := watchWith(t, refusing(), nil)
		detach(t, w.src, copies(w.src)[1])
		detach(t, w.src, copies(w.src)[0])
		pid := run(t, onConnection(client, program(t, "sh"), "-c", "exit 0"))
		w.untilExit(pid)
		a := w.one(pid)
		if a.Severity != detect.SeverityCritical || a.Trigger != domain.KindExec || a.Refused != nil || len(w.refused) != 0 {
			t.Errorf("alert = %s on %s, %d refusal(s); want critical on exec and nothing refused", a.Severity, a.Trigger, len(w.refused))
		}
	})
}

func TestTheKernelDoesNotSkipTheProgramsThatRefuse(t *testing.T) {
	requireBlock(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	w := watchWith(t, refusing(), nil)

	// Many at once on every CPU, which is when a kernel that skips a program
	// that is already running does it.
	sh := program(t, "sh")
	const workers, each = 16, 50
	failures := make(chan error, workers)
	for range workers {
		go func() {
			for range each {
				err := onConnection(client, sh, "-c", "exit 0").Run()
				if !errors.Is(err, syscall.EPERM) {
					failures <- fmt.Errorf("a shell on a connection: %w, want %s", err, syscall.EPERM.Error())
					return
				}
			}
			failures <- nil
		}()
	}
	for range workers {
		if err := <-failures; err != nil {
			t.Error(err)
		}
	}
	w.settle()

	metrics, err := w.src.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range metrics.Programs {
		if strings.HasPrefix(p.Name, shellwatchProgSwBlock) {
			t.Logf("%s was skipped %d time(s)", p.Name, p.Skipped)
		}
	}
	lost, err := w.src.Lost()
	if err != nil {
		t.Fatal(err)
	}
	if got := uint64(len(w.refused)) + lost[domain.KindRefused]; got != workers*each {
		t.Errorf("%d refusal(s) reported and %d lost, want %d in all", len(w.refused), lost[domain.KindRefused], workers*each)
	}
}

// stillRefuses checks that a source that gave up its privileges still has a
// shell on a connection refused, and still tells of it.
func stillRefuses(src *Source) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close() //nolint:errcheck // a socket of the test
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return err
	}
	defer conn.Close() //nolint:errcheck // a socket of the test
	file, err := conn.(*net.TCPConn).File()
	if err != nil {
		return err
	}
	defer file.Close() //nolint:errcheck // a socket of the test

	if err := onConnection(file, "sh", "-c", "exit 0").Run(); !errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("a shell on a connection: %w, want %s", err, syscall.EPERM.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		ev, err := src.Next(ctx)
		if err != nil {
			return fmt.Errorf("the refusal was not reported: %w", err)
		}
		if ev.Kind == domain.KindRefused && ev.Refused.Parent.PID == pidOf(os.Getpid()) {
			return nil
		}
	}
}
