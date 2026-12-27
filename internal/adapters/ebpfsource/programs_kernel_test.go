//go:build linux && (amd64 || arm64)

/*
 * @file programs_kernel_test.go
 * @brief Integration tests of the programs that run as root: the ones that give root to whoever executes them, and
 *        the ones that the kernel starts by itself.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

func TestAProgramThatGivesRootMustBeUnderTheControlOfRoot(t *testing.T) {
	requireKernel(t)
	tests := []struct {
		name string
		// owner is who the program belongs to, and caps what it gives. With
		// none it has the set-user-ID bit.
		owner int
		caps  domain.CapSet
		// dirOwner and dirMode are of the directory it is in.
		dirOwner int
		dirMode  os.FileMode
		severity detect.Severity
	}{
		{name: "in a directory of root", dirMode: 0o755},
		{name: "in a directory where everybody writes", dirMode: 0o777 | os.ModeSticky, severity: detect.SeverityHigh},
		{name: "in a directory of a user", dirOwner: nobodyUID, dirMode: 0o755, severity: detect.SeverityHigh},
		{name: "of a user, with a capability that leads to root", owner: nobodyUID, caps: 1 << domain.CapSetUID, dirMode: 0o755, severity: detect.SeverityCritical},
		{name: "of a user, with one that does not", owner: nobodyUID, caps: 1 << unix.CAP_NET_RAW, dirMode: 0o755},
		{name: "of root, with a capability that leads to root", caps: 1 << domain.CapSetUID, dirMode: 0o755},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := publicTrue(t)
			dir := filepath.Dir(path)
			if err := os.Chown(path, tt.owner, tt.owner); err != nil {
				t.Fatal(err)
			}
			if tt.caps != 0 {
				giveCapabilities(t, path, tt.caps)
			} else if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(dir, tt.dirOwner, tt.dirOwner); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tt.dirMode); err != nil {
				t.Fatal(err)
			}

			w := watch(t)
			pid := run(t, asNobody(exec.Command(path)))
			var got *domain.Creds
			w.until("exit of the program", func(ev domain.Event) bool {
				if ev.Kind == domain.KindCreds && ev.Creds.Key.PID == pidOf(pid) {
					got = ev.Creds
				}
				return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
			})
			if got == nil {
				t.Fatal("no change of credentials was reported")
			}
			p, info := got.Program, stat(t, dir)
			if got.ProgramPath != path || got.ProgramPathTruncated || p.Owner != pidOf(tt.owner) || p.Group != pidOf(tt.owner) ||
				p.DirOwner != info.Uid || p.DirGroup != info.Gid || p.DirMode != info.Mode {
				t.Errorf("reported %q and %+v, want %s in a directory of %d with mode %o", got.ProgramPath, p, path, info.Uid, info.Mode)
			}
			if tt.severity == 0 {
				if len(w.alerts) != 0 {
					t.Errorf("raised %+v, want nothing", w.alerts)
				}
				return
			}
			if a := w.one(pid); a.Rule != detect.UntrustedProgram || a.Severity != tt.severity {
				t.Errorf("alert %s, %v, want %s, %v: %q", a.Rule, a.Severity, detect.UntrustedProgram, tt.severity, a.Reasons)
			}
		})
	}
}

// modprobePath is where the kernel says, and is told, which program loads the
// modules it needs.
const modprobePath = "/proc/sys/kernel/modprobe"

// setModprobe has the kernel start another program when it needs a module,
// until the test ends. An exploit of the kernel writes the same bytes in the
// same place.
func setModprobe(t *testing.T, path string) {
	t.Helper()
	before, err := os.ReadFile(modprobePath)
	if err != nil {
		t.Skipf("this kernel loads no modules: %v", err)
	}
	if err := os.WriteFile(modprobePath, []byte(path), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(modprobePath, before, 0); err != nil {
			t.Errorf("put %s back: %v", modprobePath, err)
		}
	})
}

// needModule asks for something that this kernel can only have in a module, and
// returns when the program that the kernel started for it has ended. Any user
// can do it.
func needModule(t *testing.T) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_DECnet, unix.SOCK_STREAM, 0)
	if err == nil {
		_ = unix.Close(fd)
		t.Fatal("this kernel has the protocol already: no module was needed")
	}
}

func TestAProgramThatTheKernelStartsMustBeOneItWasSetUpTo(t *testing.T) {
	requireKernel(t)
	tests := []struct {
		name string
		// before has the kernel set up when the sensor starts, and not after.
		before   bool
		script   bool
		owner    int
		severity detect.Severity
		foreign  bool
	}{
		{name: "the one that was there when the sensor started", before: true},
		{name: "a script that was there when the sensor started", before: true, script: true},
		{name: "one that was there and belongs to a user", before: true, owner: nobodyUID, severity: detect.SeverityCritical, foreign: true},
		{name: "another program of root", severity: detect.SeverityHigh},
		{name: "another script of root", script: true, severity: detect.SeverityCritical},
		{name: "a script of a user", script: true, owner: nobodyUID, severity: detect.SeverityCritical, foreign: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := publicTrue(t)
			if tt.script {
				if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chown(path, tt.owner, tt.owner); err != nil {
				t.Fatal(err)
			}
			if tt.before {
				setModprobe(t, path)
			}
			w := watch(t)
			if !tt.before {
				setModprobe(t, path)
			}
			needModule(t)

			var helper *domain.Exec
			var asked *domain.Code
			w.until("execution of "+path, func(ev domain.Event) bool {
				if ev.Kind == domain.KindCode && ev.Code.Helper {
					asked = ev.Code
				}
				if ev.Kind == domain.KindExec && ev.Exec.Filename == path {
					helper = ev.Exec
				}
				return helper != nil
			})
			if !helper.Helper || helper.UID != 0 {
				t.Errorf("reported %+v, want a program that the kernel started as root", helper)
			}
			if (asked != nil) != tt.foreign || asked != nil && (asked.Path != path || !asked.Executed || asked.Giver != domain.Program{}) {
				t.Errorf("reported %+v about the file, want something: %v", asked, tt.foreign)
			}
			if tt.severity == 0 {
				if len(w.alerts) != 0 {
					t.Errorf("raised %+v, want nothing", w.alerts)
				}
				return
			}
			if len(w.alerts) != 1 || w.alerts[0].Rule != detect.UnexpectedHelper || w.alerts[0].Severity != tt.severity {
				t.Errorf("raised %+v, want one by %s, %v", w.alerts, detect.UnexpectedHelper, tt.severity)
			}
		})
	}
}

// request-key does this: it looks up who can answer, and executes that program
// in its own place. So does any script that ends in exec.
func TestWhatAHelperExecutesIsNotTheChoiceOfTheKernel(t *testing.T) {
	requireKernel(t)
	path := publicTrue(t)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexec /bin/sh -c 'exit 0'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	setModprobe(t, path)
	w := watch(t)
	needModule(t)

	var first, second *domain.Exec
	w.until("second execution of the helper", func(ev domain.Event) bool {
		if ev.Kind != domain.KindExec {
			return false
		}
		if ev.Exec.Filename == path {
			first = ev.Exec
		} else if first != nil && ev.Exec.Key == first.Key {
			second = ev.Exec
		}
		return second != nil
	})
	if !first.Helper || second.Helper {
		t.Errorf("started by the kernel: %v and then %v, want only the first", first.Helper, second.Helper)
	}
	if len(w.alerts) != 0 {
		t.Errorf("raised %+v, want nothing", w.alerts)
	}
}

func TestWhatTheKernelWouldStartIsTheFirstThingReported(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})
	ev := r.wait("list of helpers", func(ev domain.Event) bool { return ev.Kind == domain.KindHelpers })
	want, err := os.ReadFile(modprobePath)
	if err != nil {
		t.Skipf("this kernel loads no modules: %v", err)
	}
	if path := strings.TrimSpace(string(want)); path != "" && !slices.Contains(ev.Helpers.Paths, path) {
		t.Errorf("Paths = %q, want %s among them", ev.Helpers.Paths, path)
	}
}
