//go:build linux && (amd64 || arm64)

/*
 * @file code_kernel_test.go
 * @brief Integration tests of the code that a process runs with privileges a program gave it: a copy of the test
 *        binary with the set-user-ID bit maps files of several owners, and what is reported is checked.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// codeEnv names what a copy of this test binary is to do with the file that
// codeFileEnv names. See TestMain.
const (
	codeEnv     = "SHELLWATCH_TEST_CODE"
	codeFileEnv = "SHELLWATCH_TEST_CODE_FILE"
)

// What a copy of the test binary can do with a file.
const (
	actLoad       = "load"        // map it as code
	actRead       = "read"        // map it as data
	actWaitLoad   = "wait-load"   // wait for a line, then load
	actDropLoad   = "drop-load"   // give up root for good, then load
	actForkLoad   = "fork-load"   // create a process that loads it
	actRun        = "run"         // execute it, with the real user it was started by
	actRootRun    = "root-run"    // become root in full, as sudo does, then execute it
	actSavedRun   = "saved-run"   // keep root only as the saved user, then execute it
	actMemoryLoad = "memory-load" // map code of a file that exists only in memory
)

// useCode does one thing with a file and ends the process.
func useCode(act, path string) {
	runtime.LockOSThread()
	fail := func(doing string, err error) {
		fmt.Fprintf(os.Stderr, "%s: %s: %v\n", act, doing, err)
		os.Exit(1)
	}
	setresuid := func(uid, euid, suid uintptr) {
		if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, uid, euid, suid); errno != 0 {
			fail("setresuid", errno)
		}
	}
	load := func(fd, prot int) {
		if _, err := unix.Mmap(fd, 0, os.Getpagesize(), prot, unix.MAP_PRIVATE); err != nil {
			fail("mmap", err)
		}
	}
	open := func() int {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			fail("open", err)
		}
		return fd
	}

	switch act {
	case actLoad:
		load(open(), unix.PROT_READ|unix.PROT_EXEC)
		// A second time, which is not news.
		load(open(), unix.PROT_READ|unix.PROT_EXEC)
	case actRead:
		load(open(), unix.PROT_READ)
	case actWaitLoad:
		if _, err := os.Stdin.Read(make([]byte, 1)); err != nil {
			fail("wait", err)
		}
		load(open(), unix.PROT_READ|unix.PROT_EXEC)
	case actDropLoad:
		setresuid(nobodyUID, nobodyUID, nobodyUID)
		load(open(), unix.PROT_READ|unix.PROT_EXEC)
	case actForkLoad:
		fd := open()
		// The child shares nothing with the Go runtime: it only makes calls.
		// A clone that shares nothing is a fork, and unlike fork it is a
		// system call of every architecture.
		pid, _, errno := unix.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
		if pid == 0 && errno == 0 {
			_, _, errno = unix.RawSyscall6(unix.SYS_MMAP, 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE, uintptr(fd), 0)
			unix.RawSyscall(unix.SYS_EXIT_GROUP, uintptr(errno), 0, 0)
		}
		var status unix.WaitStatus
		if _, err := unix.Wait4(int(pid), &status, 0, nil); err != nil || status != 0 {
			fail(fmt.Sprintf("the child ended with %d", status), err)
		}
	case actRun:
		fail("execute", unix.Exec(path, []string{path}, nil))
	case actRootRun:
		setresuid(0, 0, 0)
		fail("execute", unix.Exec(path, []string{path}, nil))
	case actSavedRun:
		setresuid(nobodyUID, nobodyUID, 0)
		fail("execute", unix.Exec(path, []string{path}, nil))
	case actMemoryLoad:
		fd, err := unix.MemfdCreate("code", unix.MFD_CLOEXEC)
		if err != nil {
			fail("memfd_create", err)
		}
		if err := unix.Ftruncate(fd, int64(os.Getpagesize())); err != nil {
			fail("ftruncate", err)
		}
		load(fd, unix.PROT_READ|unix.PROT_EXEC)
	default:
		fail("know what to do", unix.EINVAL)
	}
	os.Exit(0)
}

// setuidCopy returns the path of a copy of the test binary that runs as root
// whoever starts it, and that of the program true next to it, or of a script
// that runs it, which belongs to owner.
func setuidCopy(t *testing.T, owner int, mode os.FileMode, script bool) (self, file string) {
	t.Helper()
	self = publicCopy(t, launcher(t))
	if err := os.Chmod(self, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(program(t, "true"))
	if err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(filepath.Dir(self), "file")
	if script {
		data = []byte("#!" + program(t, "true") + "\n")
	}
	if err := os.WriteFile(file, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(file, owner, owner); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, mode); err != nil {
		t.Fatal(err)
	}
	return self, file
}

// using returns the command that has a copy of the test binary do something
// with a file.
func using(self, act, file string) *exec.Cmd {
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), codeEnv+"="+act, codeFileEnv+"="+file)
	return cmd
}

// codeOf runs a command to its end, which must be a success, and returns what
// was reported about the code it ran, with the alerts about it. The processes
// it creates count as well.
func codeOf(t *testing.T, w *watcher, cmd *exec.Cmd) ([]*domain.Code, []detect.Alert) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", cmd.Path, err, out)
	}
	var got []*domain.Code
	w.until("exit of the program", func(ev domain.Event) bool {
		if ev.Kind == domain.KindCode {
			got = append(got, ev.Code)
		}
		return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(cmd.Process.Pid)
	})
	return got, w.alerts
}

func TestCodeThatIsNotOfRootInAPrivilegedProcessIsACriticalFinding(t *testing.T) {
	requireKernel(t)
	tests := []struct {
		name  string
		act   string
		owner int
		group int
		mode  os.FileMode
		// plain takes the set-user-ID bit off the program, and root has it
		// started by root.
		plain, root bool
		// capability has the program give one capability, and not root.
		capability bool
		script     bool
		found      bool
		executed   bool
	}{
		{name: "a library of the user", act: actLoad, owner: nobodyUID, mode: 0o755, found: true},
		{name: "a library that everybody can write", act: actLoad, mode: 0o777, found: true},
		{name: "a library that a group can write", act: actLoad, group: 50, mode: 0o775, found: true},
		{name: "a library of the user, in a process it created", act: actForkLoad, owner: nobodyUID, mode: 0o755, found: true},
		{name: "a program of the user", act: actRun, owner: nobodyUID, mode: 0o755, found: true, executed: true},

		{name: "a script of the user", act: actRun, owner: nobodyUID, mode: 0o755, script: true, found: true, executed: true},
		{name: "a script of root", act: actRun, mode: 0o755, script: true},
		{name: "a script of the user, after becoming root in full", act: actRootRun, owner: nobodyUID, mode: 0o755, script: true},

		{name: "a library of the user, with one capability", act: actLoad, owner: nobodyUID, mode: 0o755, capability: true, found: true},
		{name: "a script of the user, which does not get the capability", act: actRun, owner: nobodyUID, mode: 0o755, capability: true, script: true},
		{name: "a program of the user, which does not get the capability", act: actRun, owner: nobodyUID, mode: 0o755, capability: true},
		{name: "a program of the user, which does not get the saved root", act: actSavedRun, owner: nobodyUID, mode: 0o755},
		{name: "a file that exists only in memory, with one capability", act: actMemoryLoad, mode: 0o755, capability: true},

		{name: "a library of root", act: actLoad, mode: 0o755},
		{name: "a file of the user that is only read", act: actRead, owner: nobodyUID, mode: 0o755},
		{name: "a library of the user, after giving up root", act: actDropLoad, owner: nobodyUID, mode: 0o755},
		{name: "a program of the user, after becoming root in full", act: actRootRun, owner: nobodyUID, mode: 0o755},
		{name: "a file that exists only in memory", act: actMemoryLoad, mode: 0o755},
		{name: "a library of the user, with no privileges", act: actLoad, owner: nobodyUID, mode: 0o755, plain: true},
		{name: "a library of the user, started by root", act: actLoad, owner: nobodyUID, mode: 0o755, root: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			self, file := setuidCopy(t, tt.owner, tt.mode, tt.script)
			if tt.group != 0 {
				if err := os.Chown(file, tt.owner, tt.group); err != nil {
					t.Fatal(err)
				}
			}
			if tt.plain {
				if err := os.Chmod(self, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if tt.capability {
				if err := os.Chmod(self, 0o755); err != nil {
					t.Fatal(err)
				}
				giveCapabilities(t, self, 1<<unix.CAP_NET_RAW)
			}
			cmd := using(self, tt.act, file)
			if !tt.root {
				cmd = asNobody(cmd)
			}
			got, alerts := codeOf(t, watch(t), cmd)
			if !tt.found {
				if len(got) != 0 || len(alerts) != 0 {
					t.Fatalf("reported %+v and raised %+v, want nothing", got, alerts)
				}
				return
			}

			if len(got) != 1 {
				t.Fatalf("%d files reported, want 1: %+v", len(got), got)
			}
			c, info := got[0], stat(t, file)
			if c.Path != file || c.PathTruncated || c.File.Ino != info.Ino || c.Owner != uint32(tt.owner) || //nolint:gosec // a user id of the tests
				os.FileMode(c.Mode).Perm() != tt.mode || c.Executed != tt.executed || c.InExec {
				t.Errorf("reported %+v, want %s of user %d with mode %o, executed: %v", c, file, tt.owner, tt.mode, tt.executed)
			}
			if c.Giver.File.Ino != stat(t, self).Ino || (c.Giver.Mode&domain.ModeSetUID == 0) != tt.capability || c.Giver.Owner != 0 {
				t.Errorf("the privileges came from %+v, want the program that was started", c.Giver)
			}
			if len(alerts) != 1 || alerts[0].Rule != detect.ForeignCode || alerts[0].Severity != detect.SeverityCritical ||
				alerts[0].Code == nil || alerts[0].Code.Path != file || alerts[0].Filename != self {
				t.Errorf("alerts = %+v, want one critical by %s, of %s about %s", alerts, detect.ForeignCode, self, file)
			}
		})
	}
}

// The user makes a file in memory and starts the program with it open. Nobody
// but the user can have written it: a program that is root makes files of root.
func TestAFileInMemoryThatTheUserMadeIsForeignCode(t *testing.T) {
	requireKernel(t)
	self, _ := setuidCopy(t, nobodyUID, 0o755, false)
	fd, err := unix.MemfdCreate("code", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "code") //nolint:gosec // a descriptor is not negative
	defer f.Close()
	if err := errors.Join(f.Truncate(int64(os.Getpagesize())), f.Chown(nobodyUID, nobodyUID)); err != nil {
		t.Fatal(err)
	}
	cmd := asNobody(using(self, actLoad, "/proc/self/fd/3"))
	cmd.ExtraFiles = []*os.File{f}
	got, alerts := codeOf(t, watch(t), cmd)
	if len(got) != 1 || got[0].Path != "/memfd:code" || got[0].Owner != nobodyUID || len(alerts) != 1 {
		t.Errorf("reported %+v and raised %+v, want one of each about the file", got, alerts)
	}
}

// Its execution was not seen, but what it runs is a set-user-ID program.
func TestForeignCodeInAProcessThatWasAlreadyRunningIsFound(t *testing.T) {
	requireKernel(t)
	self, file := setuidCopy(t, nobodyUID, 0o755, false)
	cmd := asNobody(using(self, actWaitLoad, file))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w := watchAlone(t)
	if _, err := stdin.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	w.untilExit(cmd.Process.Pid)
	if a := w.one(cmd.Process.Pid); a.Rule != detect.ForeignCode || a.Code == nil || a.Code.Path != file {
		t.Errorf("alert = %+v, want one by %s about %s", a, detect.ForeignCode, file)
	}
}

func TestForeignCodeIsReportedOnceByWhicheverCopyOfTheHookRuns(t *testing.T) {
	requireKernel(t)
	self, file := setuidCopy(t, nobodyUID, 0o755, false)
	for name, off := range map[string]func(*Source) *ebpf.Program{
		"the spare": func(s *Source) *ebpf.Program { return s.objs.SwCode },
		"the first": func(s *Source) *ebpf.Program { return s.objs.SwCodeSpare },
	} {
		t.Run("with "+name, func(t *testing.T) {
			w := watchAlone(t)
			detach(t, w.src, off(w.src))
			if got, _ := codeOf(t, w, asNobody(using(self, actLoad, file))); len(got) != 1 {
				t.Errorf("%d files reported, want 1: %+v", len(got), got)
			}
		})
	}
}

// The hook that sees the execution being asked for is skipped. The kernel maps
// the program then, when the process already runs it.
func TestAForeignProgramIsFoundWhenTheStartOfItsExecutionWasMissed(t *testing.T) {
	requireKernel(t)
	self, file := setuidCopy(t, nobodyUID, 0o755, false)
	w := watchAlone(t)
	detach(t, w.src, w.src.objs.SwCodeExec)
	got, alerts := codeOf(t, w, asNobody(using(self, actRun, file)))
	if len(got) != 1 || got[0].Executed || !got[0].InExec || got[0].Path != file {
		t.Fatalf("reported %+v, want %s, mapped by the kernel", got, file)
	}
	if len(alerts) != 1 || alerts[0].Filename != "" {
		t.Errorf("raised %+v, want one that does not name the program from before", alerts)
	}
}

// The hook that sees the credentials being installed is skipped. The code is
// mapped right after that, long before anything else looks at them.
func TestForeignCodeIsFoundWhenTheInstallationOfThePrivilegesWasMissed(t *testing.T) {
	requireKernel(t)
	self, file := setuidCopy(t, nobodyUID, 0o755, false)
	w := watchAlone(t)
	detach(t, w.src, w.src.objs.SwCreds)
	detach(t, w.src, w.src.objs.SwCredsSpare)
	if got, alerts := codeOf(t, w, asNobody(using(self, actLoad, file))); len(got) != 1 || len(alerts) != 1 {
		t.Errorf("reported %+v and raised %+v, want one of each", got, alerts)
	}
}

func TestThePathOfForeignCodeIsTheOneItIsReachedBy(t *testing.T) {
	requireKernel(t)
	self, file := setuidCopy(t, nobodyUID, 0o755, false)
	dir := filepath.Dir(self)

	deep := filepath.Join(dir, strings.Repeat("a", 70), "b", "c", "d", "e", "f", "g", "h", "i")
	if err := os.MkdirAll(filepath.Dir(deep), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, deep); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(dir, strings.Repeat("n", 64))
	if err := os.Link(file, long); err != nil {
		t.Fatal(err)
	}
	bound := filepath.Join(dir, "bound")
	if err := os.WriteFile(bound, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(file, bound, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(bound, unix.MNT_DETACH) })
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name, file, path string
		truncated        bool
	}{
		{name: "a file mounted on another", file: bound, path: bound},
		{name: "a symbolic link", file: link, path: file},
		{name: "many directories", file: deep, path: "b/c/d/e/f/g/h/i", truncated: true},
		{name: "a long name", file: long, path: strings.TrimPrefix(dir, "/") + "/" + strings.Repeat("n", 63), truncated: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := codeOf(t, watch(t), asNobody(using(self, actLoad, tt.file)))
			if len(got) != 1 || got[0].Path != tt.path || got[0].PathTruncated != tt.truncated {
				t.Errorf("reported %+v, want %q, truncated: %v", got, tt.path, tt.truncated)
			}
		})
	}
}

// Programs of the system that have the set-user-ID bit, run by an ordinary
// user: all of their code is of root.
func TestTheSetUserIDProgramsOfTheSystemRunNoForeignCode(t *testing.T) {
	requireKernel(t)
	ran := 0
	for _, name := range []string{"su", "sudo", "passwd", "mount", "umount", "newgrp", "chsh", "gpasswd", "pkexec"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode()&os.ModeSetuid == 0 {
			continue
		}
		// The file systems of the VM ignore the bit: a copy has it.
		path = publicCopy(t, path)
		if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
			t.Fatal(err)
		}
		ran++
		t.Run(name, func(t *testing.T) {
			w := watch(t)
			cmd := asNobody(exec.Command(path, "--version"))
			pid := run(t, cmd)
			gained := false
			w.until("exit of "+name, func(ev domain.Event) bool {
				gained = gained || ev.Kind == domain.KindCreds && ev.Creds.Key.PID == pidOf(pid)
				if ev.Kind == domain.KindCode {
					t.Errorf("reported %+v", ev.Code)
				}
				return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
			})
			if !gained {
				t.Error("it was given no privileges: nothing was tried")
			}
			if len(w.alerts) != 0 {
				t.Errorf("raised %+v", w.alerts)
			}
		})
	}
	if ran == 0 {
		t.Skip("this system has no set-user-ID program of root")
	}
}
