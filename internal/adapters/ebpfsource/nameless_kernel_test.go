//go:build linux && amd64

/*
 * @file nameless_kernel_test.go
 * @brief Integration tests of the program with no name: a copy of the test binary executes a harmless program
 *        from a file in memory, from one that was removed and from ordinary ones, and what the kernel side
 *        says about each file, and what the engine raises, is checked. See ADR 0026.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// imageEnv names how a copy of this test binary is to execute the program that
// imageFileEnv names, and imageDirEnv a directory it may write in. imageSelfEnv
// names the copy that a copy starts, when it is not to be itself. See TestMain.
const (
	imageEnv     = "SHELLWATCH_TEST_IMAGE"
	imageFileEnv = "SHELLWATCH_TEST_IMAGE_FILE"
	imageDirEnv  = "SHELLWATCH_TEST_IMAGE_DIR"
	imageSelfEnv = "SHELLWATCH_TEST_IMAGE_SELF"
)

// The ways a copy of the test binary can execute a program.
const (
	viaMemoryPath  = "memory-path"  // from a file of memfd_create, through /proc/self/fd
	viaMemoryEmpty = "memory-empty" // the same, with execveat and an empty path
	viaRemoved     = "removed"      // from a file that was removed while it was open, with execveat
	viaRemovedPath = "removed-path" // the same, through /proc/self/fd
	viaUnnamed     = "unnamed"      // from a file of O_TMPFILE, which never had a name
	viaOtherName   = "other-name"   // from a file that lost the name it was opened by and has another
	viaNamed       = "named"        // from an ordinary copy in the directory
	viaThenRemoved = "then-removed" // from an ordinary copy, removed once it runs
	viaRemovedSoon = "removed-soon" // from an ordinary copy, removed the moment the kernel says it has started
	viaWaits       = "waits"        // say that it runs, and wait until its input ends
	viaItself      = "itself"       // the copy removes its own file and executes itself again
	viaCloned      = "cloned"       // the copy executes a copy of itself that is in memory
	viaPadded      = "padded"       // from a file in memory, made as long as the copy that asks
	viaScript      = "script"       // a script in memory, which the kernel hands to its interpreter
	viaLoader      = "loader"       // the dynamic loader is executed, and told to load a file in memory
	viaMapped      = "mapped"       // nothing is executed: a file in memory is mapped as code
	viaChild       = "child:"       // start a copy of itself that does what follows, and wait
	viaNothing     = "nothing"      // end at once
)

// loader is the dynamic loader of this architecture.
const loader = "/lib64/ld-linux-x86-64.so.2"

// execveat executes the file behind a descriptor, with no path and an empty
// environment. It returns only if that failed.
func execveat(fd int, argv []string) error {
	empty, err := unix.BytePtrFromString("")
	if err != nil {
		return err
	}
	args, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	env := []*byte{nil}
	_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(empty)),
		uintptr(unsafe.Pointer(&args[0])), uintptr(unsafe.Pointer(&env[0])), unix.AT_EMPTY_PATH, 0)
	return errno
}

// useImage executes a program in one of those ways. It ends the process if the
// program does not.
func useImage(how, path, dir string) {
	runtime.LockOSThread()
	fail := func(doing string, err error) {
		fmt.Fprintf(os.Stderr, "%s: %s: %v\n", how, doing, err)
		os.Exit(1)
	}
	must := func(doing string, err error) {
		if err != nil {
			fail(doing, err)
		}
	}
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		must("read", err)
		return data
	}
	// inMemory returns a file of memfd_create with the given content. The
	// descriptor stays open across an execution: an interpreter has to open
	// the script that it is handed.
	inMemory := func(name string, data []byte) int {
		fd, err := unix.MemfdCreate(name, 0)
		must("memfd_create", err)
		_, err = unix.Write(fd, data)
		must("write", err)
		return fd
	}
	// copied returns the path of a copy of the program in the directory.
	copied := func(name string) string {
		to := filepath.Join(dir, name)
		must("copy", os.WriteFile(to, read(path), 0o755))
		return to
	}
	// held opens a file to read and removes the name it was opened by.
	held := func(name string) int {
		fd, err := unix.Open(name, unix.O_RDONLY, 0)
		must("open", err)
		must("remove", os.Remove(name))
		return fd
	}
	through := func(fd int) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }
	argv := []string{"image"}
	// What a copy of this binary that is executed again is told: to end.
	done := []string{imageEnv + "=" + viaNothing}

	if what, ok := strings.CutPrefix(how, viaChild); ok {
		self, err := os.Executable()
		must("find itself", err)
		if other := os.Getenv(imageSelfEnv); other != "" {
			self = other
		}
		cmd := exec.Command(self)
		cmd.Env = append(os.Environ(), imageEnv+"="+what)
		cmd.Stderr = os.Stderr
		must("run a copy of itself", cmd.Run())
		os.Exit(0)
	}
	switch how {
	case viaNothing:
	case viaMemoryPath:
		fail("execute", unix.Exec(through(inMemory("image", read(path))), argv, nil))
	case viaMemoryEmpty:
		fail("execute", execveat(inMemory("image", read(path)), argv))
	case viaRemoved:
		fail("execute", execveat(held(copied("removed")), argv))
	case viaRemovedPath:
		fail("execute", unix.Exec(through(held(copied("removed"))), argv, nil))
	case viaUnnamed:
		fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR, 0o755)
		must("open with O_TMPFILE", err)
		_, err = unix.Write(fd, read(path))
		must("write", err)
		// The kernel does not execute a file that is open for writing.
		again, err := unix.Open(through(fd), unix.O_RDONLY, 0)
		must("open again", err)
		must("close", unix.Close(fd))
		fail("execute", execveat(again, argv))
	case viaOtherName:
		first := copied("first")
		must("link", os.Link(first, filepath.Join(dir, "second")))
		fail("execute", execveat(held(first), argv))
	case viaNamed:
		to := copied("named")
		fail("execute", unix.Exec(to, argv, nil))
	case viaThenRemoved, viaRemovedSoon:
		// A copy of this program says that it runs and waits, and its file
		// is removed meanwhile.
		to := filepath.Join(dir, how)
		// One byte longer, so that it is not taken for a copy of who asks.
		must("copy", os.WriteFile(to, append(read("/proc/self/exe"), 0), 0o755))
		cmd := exec.Command(to)
		cmd.Env = []string{imageEnv + "=" + viaWaits}
		in, err := cmd.StdinPipe()
		must("pipe", err)
		out, err := cmd.StdoutPipe()
		must("pipe", err)
		must("start", cmd.Start())
		if how == viaThenRemoved {
			// Start comes back when the kernel can no longer refuse the
			// execution, which is a little before it has finished. The
			// program has started for sure once it has written something.
			_, err := out.Read(make([]byte, 1))
			must("hear the program", err)
		}
		must("remove", os.Remove(to))
		must("close", in.Close())
		must("wait", cmd.Wait())
	case viaWaits:
		_, err := os.Stdout.WriteString("\n")
		must("write", err)
		_, _ = io.Copy(io.Discard, os.Stdin)
	case viaItself:
		self, err := os.Executable()
		must("find itself", err)
		must("remove", os.Remove(self))
		fail("execute", unix.Exec("/proc/self/exe", argv, done))
	case viaCloned:
		fail("execute", unix.Exec(through(inMemory("cloned", read("/proc/self/exe"))), argv, done))
	case viaPadded:
		data, self := read(path), read("/proc/self/exe")
		data = append(data, make([]byte, len(self)-len(data))...)
		fail("execute", unix.Exec(through(inMemory("padded", data)), argv, nil))
	case viaScript:
		fail("execute", unix.Exec(through(inMemory("script", []byte("#!/bin/sh\nexit 0\n"))), argv, nil))
	case viaLoader:
		fail("execute", unix.Exec(loader, []string{loader, through(inMemory("image", read(path)))}, nil))
	case viaMapped:
		fd := inMemory("code", make([]byte, os.Getpagesize()))
		_, err := unix.Mmap(fd, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE)
		must("mmap", err)
	default:
		fail("know what to do", unix.EINVAL)
	}
	os.Exit(0)
}

// asker returns the path of a copy of the test binary that belongs to owner,
// in a directory of its own that everybody can enter.
func asker(t *testing.T, owner int) string {
	t.Helper()
	path := launcher(t)
	if err := os.Chown(path, owner, owner); err != nil {
		t.Fatal(err)
	}
	return path
}

// inMemoryDir returns a directory with a file system of its own, in memory, and
// the given mode. Not every file system of every kernel has O_TMPFILE: the
// overlay that the VM runs on has it only in the newer ones.
func inMemoryDir(t *testing.T, mode uint32) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "shellwatch-image-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := unix.Mount("shellwatch-test", dir, "tmpfs", unix.MS_NODEV, fmt.Sprintf("mode=%o,size=64m", mode)); err != nil {
		t.Fatalf("mount a file system in memory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(dir, unix.MNT_DETACH); err != nil {
			t.Errorf("unmount %s: %v", dir, err)
		}
	})
	return dir
}

// executing has a copy of the test binary execute a program in one of the ways
// of useImage.
func executing(t *testing.T, self, how string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), imageEnv+"="+how, imageFileEnv+"="+program(t, "true"), imageDirEnv+"="+inMemoryDir(t, 0o755))
	cmd.Stderr = os.Stderr
	return cmd
}

// executions runs a command and returns the pid it had, whether it ended well,
// and every execution that it and what it created made.
func executions(t *testing.T, w *watcher, cmd *exec.Cmd) (pid int, ok bool, seen []*domain.Exec) {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", cmd.Path, err)
	}
	pid = cmd.Process.Pid
	ok = cmd.Wait() == nil
	mine := map[uint32]bool{pidOf(pid): true}
	w.until("exit of the process", func(ev domain.Event) bool {
		switch {
		case ev.Kind == domain.KindFork && mine[ev.Fork.Parent.PID]:
			mine[ev.Fork.Key.PID] = true
		case ev.Kind == domain.KindExec && mine[ev.Exec.Key.PID]:
			seen = append(seen, ev.Exec)
		}
		return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
	})
	return pid, ok, seen
}

// byNameless returns the alerts of the rule about a process pid or one that
// descends from it.
func byNameless(w *watcher, pid int) []detect.Alert {
	var found []detect.Alert
	for _, a := range concerning(w, pid) {
		if a.Rule == detect.NamelessProgram {
			found = append(found, a)
		}
	}
	return found
}

// A program is a file, and a file has a name. The kernel counts the names: it
// says zero for a file of memfd_create, for one of O_TMPFILE and for one that
// was removed while it was held open, whichever way the execution is asked
// for. And it says so for nothing else.
func TestAProgramWithNoNameIsFoundWhenItIsExecuted(t *testing.T) {
	requireKernel(t)
	const none = detect.Severity(0)
	tests := []struct {
		how       string
		nameless  bool
		anonymous bool
		severity  detect.Severity
	}{
		{how: viaMemoryPath, nameless: true, anonymous: true, severity: detect.SeverityHigh},
		{how: viaMemoryEmpty, nameless: true, anonymous: true, severity: detect.SeverityHigh},
		{how: viaRemoved, nameless: true, severity: detect.SeverityMedium},
		{how: viaRemovedPath, nameless: true, severity: detect.SeverityMedium},
		{how: viaUnnamed, nameless: true, severity: detect.SeverityMedium},
		// A file that has another name can still be found.
		{how: viaOtherName, severity: none},
		{how: viaNamed, severity: none},
		// The name is there when the execution ends. What happens to it
		// once the program runs is not seen.
		{how: viaThenRemoved, severity: none},
	}
	self := asker(t, 0)
	for _, tt := range tests {
		t.Run(tt.how, func(t *testing.T) {
			w := watch(t)
			pid, ok, seen := executions(t, w, executing(t, self, tt.how))
			if !ok {
				t.Fatal("the program did not run")
			}
			// The first execution is that of the copy of the test binary, and
			// the last one that of the program.
			if len(seen) < 2 {
				t.Fatalf("%d execution(s) reported, want that of the copy and that of the program", len(seen))
			}
			if first := seen[0]; first.Nameless || first.Anonymous || first.DirMode&unix.S_IFMT != unix.S_IFDIR {
				t.Errorf("the copy of the test binary: nameless %v, anonymous %v, directory mode %o; it is an ordinary file",
					first.Nameless, first.Anonymous, first.DirMode)
			}
			last := seen[len(seen)-1]
			if last.Nameless != tt.nameless || last.Anonymous != tt.anonymous {
				t.Errorf("the program: nameless %v, anonymous %v, want %v and %v", last.Nameless, last.Anonymous, tt.nameless, tt.anonymous)
			}
			if tt.anonymous && (last.ExeFS != unix.TMPFS_MAGIC || last.DirMode != 0) {
				t.Errorf("a file in memory: file system %#x and directory mode %o, want that of memory and no directory", last.ExeFS, last.DirMode)
			}
			got := byNameless(w, pid)
			if tt.severity == none {
				if len(got) != 0 {
					t.Errorf("%d alert(s), want none: %+v", len(got), got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("%d alert(s), want 1: %+v", len(got), got)
			}
			a := got[0]
			if a.Severity != tt.severity || a.Change != detect.Opened || a.Trigger != domain.KindExec {
				t.Errorf("severity %s, change %s on %s, want %s, opened on exec", a.Severity, a.Change, a.Trigger, tt.severity)
			}
			// The alert names the program that asked: it is what an exception
			// can go by, and what is left to look at.
			var st unix.Stat_t
			if err := unix.Stat(self, &st); err != nil {
				t.Fatal(err)
			}
			if a.Asker == nil || a.Asker.Exe.Ino != st.Ino || a.Asker.ExeName != "launcher" {
				t.Errorf("asker = %+v, want the copy of the test binary, inode %d", a.Asker, st.Ino)
			}
		})
	}
}

// The runtimes of containers execute a copy of themselves, so that a container
// cannot write to the program of the machine. What tells it is the size, and
// that only root can change the original. A file of that size that is
// something else passes for it: it is measured here, and written down.
func TestACopyOfTheProgramThatAskedIsLow(t *testing.T) {
	requireKernel(t)
	tests := []struct {
		name     string
		owner    int
		how      string
		severity detect.Severity
	}{
		{name: "a copy of a program of root", how: viaCloned, severity: detect.SeverityLow},
		{name: "a copy of a program of somebody else", owner: nobodyUID, how: viaCloned, severity: detect.SeverityHigh},
		{name: "another program made as long", how: viaPadded, severity: detect.SeverityLow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := watch(t)
			pid, ok, _ := executions(t, w, executing(t, asker(t, tt.owner), tt.how))
			if !ok {
				t.Fatal("the program did not run")
			}
			got := byNameless(w, pid)
			if len(got) != 1 || got[0].Severity != tt.severity {
				t.Fatalf("alerts = %+v, want one that is %s", got, tt.severity)
			}
			said := slices.ContainsFunc(got[0].Reasons, func(why string) bool { return strings.Contains(why, "a copy of itself") })
			if said != (tt.severity == detect.SeverityLow) {
				t.Errorf("reasons = %q", got[0].Reasons)
			}
		})
	}
}

// A program that an upgrade replaced still runs from the old file, which has
// no name by then. When it executes itself again through /proc/self/exe
// nothing new runs.
func TestAProgramThatRunsItselfAgainAfterItsFileWasRemovedRaisesNothing(t *testing.T) {
	requireKernel(t)
	w := watch(t)
	pid, ok, seen := executions(t, w, executing(t, asker(t, 0), viaItself))
	if !ok || len(seen) != 2 {
		t.Fatalf("ended well: %v, with %d execution(s), want 2", ok, len(seen))
	}
	if again := seen[1]; !again.Nameless || again.Anonymous || again.Exe != seen[0].Exe {
		t.Errorf("the second execution: nameless %v, anonymous %v, file %+v; want the file of the first, %+v, with no name",
			again.Nameless, again.Anonymous, again.Exe, seen[0].Exe)
	}
	if got := byNameless(w, pid); len(got) != 0 {
		t.Errorf("%d alert(s), want none: %+v", len(got), got)
	}
}

// What gets past, measured: the kernel executes the interpreter of a script
// and the dynamic loader, which are ordinary files, and what they read or map
// afterwards is not an execution. Nor is code that a process maps by itself.
func TestWhatRunsFromMemoryWithoutBeingExecutedRaisesNothing(t *testing.T) {
	requireKernel(t)
	if _, err := os.Stat(loader); err != nil {
		t.Skipf("no dynamic loader at %s", loader)
	}
	for _, how := range []string{viaScript, viaLoader, viaMapped} {
		t.Run(how, func(t *testing.T) {
			w := watch(t)
			pid, ok, seen := executions(t, w, executing(t, asker(t, 0), how))
			if !ok {
				t.Fatal("the program did not run")
			}
			for _, x := range seen {
				if x.Nameless {
					t.Errorf("the execution of %q is of a file with no name", x.Filename)
				}
			}
			if got := concerning(w, pid); len(got) != 0 {
				t.Errorf("%d alert(s), want none: %+v", len(got), got)
			}
		})
	}
}

// An ordinary program in a directory where everybody writes, as a build leaves
// its tests in /tmp, raises nothing. The kernel side says whose the directory
// is, for whoever reads the recording.
func TestAProgramInADirectoryOfEverybodyRaisesNothing(t *testing.T) {
	requireKernel(t)
	dir := inMemoryDir(t, 0o1777)
	data, err := os.ReadFile(program(t, "true"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "test-binary")
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, nobodyUID, nobodyUID); err != nil {
		t.Fatal(err)
	}
	w := watch(t)
	cmd := exec.Command(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobodyUID, Gid: nobodyUID}}
	pid, ok, seen := executions(t, w, cmd)
	if !ok || len(seen) != 1 {
		t.Fatalf("ended well: %v, with %d execution(s), want 1", ok, len(seen))
	}
	x := seen[0]
	if x.Nameless || x.Anonymous || x.ExeFS != unix.TMPFS_MAGIC || x.DirOwner != 0 || x.DirMode != unix.S_IFDIR|0o1777 || x.ExeOwner != nobodyUID {
		t.Errorf("nameless %v, anonymous %v, file system %#x, directory of %d with mode %o, file of %d",
			x.Nameless, x.Anonymous, x.ExeFS, x.DirOwner, x.DirMode, x.ExeOwner)
	}
	if got := concerning(w, pid); len(got) != 0 {
		t.Errorf("%d alert(s), want none: %+v", len(got), got)
	}
}

// The file has no identity to name, so an exception names the program that
// asks for the execution, and where that one runs.
func TestAnExceptionForAProgramWithNoNameNamesTheProgramThatAsked(t *testing.T) {
	requireKernel(t)
	self := asker(t, 0)
	except := exceptions(t, fmt.Sprintf(`
  - id: copies-itself
    rule: X1
    reason: the test executes a copy of itself from memory on purpose
    executable: %s
    descends_from: %s
`, self, self))
	w := watchWith(t, Options{}, except)

	// Below a process that runs the same program: the place of the exception.
	pid, ok, _ := executions(t, w, executing(t, self, viaChild+viaCloned))
	if !ok {
		t.Fatal("the program did not run")
	}
	if got := byNameless(w, pid); len(got) != 0 {
		t.Errorf("%d alert(s) where the exception expects the program, want none: %+v", len(got), got)
	}
	if hits := except.Hits(); len(hits) != 1 || hits[0].Count != 1 {
		t.Errorf("hits = %+v, want the exception applied once", hits)
	}

	// The same program somewhere else.
	pid, ok, _ = executions(t, w, executing(t, self, viaCloned))
	if !ok {
		t.Fatal("the program did not run")
	}
	if got := byNameless(w, pid); len(got) != 1 {
		t.Errorf("%d alert(s) where the exception does not expect the program, want 1: %+v", len(got), got)
	}

	// Another program in the same place.
	other := asker(t, 0)
	cmd := executing(t, self, viaChild+viaCloned)
	cmd.Env = append(cmd.Env, imageSelfEnv+"="+other)
	pid, ok, _ = executions(t, w, cmd)
	if !ok {
		t.Fatal("the program did not run")
	}
	if got := byNameless(w, pid); len(got) != 1 {
		t.Errorf("%d alert(s) about another program in that place, want 1: %+v", len(got), got)
	}
	if hits := except.Hits(); hits[0].Count != 1 {
		t.Errorf("the exception applied %d time(s), want 1", hits[0].Count)
	}
}

// A file with no name that runs with a connection as its standard descriptors
// is one incident: the first detection opens it, and this one joins it.
func TestAProgramWithNoNameOnAConnectionIsOneIncident(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	w := watch(t)
	cmd := executing(t, asker(t, 0), viaMemoryPath)
	cmd.Stdin, cmd.Stdout = client, client
	pid, ok, _ := executions(t, w, cmd)
	if !ok {
		t.Fatal("the program did not run")
	}
	got := concerning(w, pid)
	if len(got) < 2 {
		t.Fatalf("%d alert(s), want one of each detection: %+v", len(got), got)
	}
	last := got[len(got)-1]
	if last.Rule != detect.NamelessProgram || last.Change != detect.Escalated || last.Incident != got[0].Incident ||
		!slices.Equal(last.Rules, []detect.Rule{detect.DirectShell, detect.NamelessProgram}) {
		t.Errorf("the last alert: rule %s, change %s, incident %d of rules %v; want %s, escalated, incident %d of both",
			last.Rule, last.Change, last.Incident, last.Rules, detect.NamelessProgram, got[0].Incident)
	}
}

// The names are counted when the execution ends, and the kernel tells whoever
// asked that the program has started a little before that. A file that its
// creator removes in between may be counted with a name or without one. When it
// is without, the alert is the medium one of a file that was removed, which is
// what happened.
func TestAFileRemovedWhileItIsBeingExecutedIsSeenWithANameOrAsRemoved(t *testing.T) {
	requireKernel(t)
	const times = 20
	self := asker(t, 0)
	without := 0
	for n := range times {
		// A sensor of its own each time: one that has said it once counts
		// the next ones as more of the same.
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			w := watch(t)
			pid, ok, seen := executions(t, w, executing(t, self, viaRemovedSoon))
			if !ok || len(seen) < 2 {
				t.Fatalf("ended well: %v, with %d execution(s), want 2", ok, len(seen))
			}
			last := seen[len(seen)-1]
			if last.Anonymous {
				t.Fatal("the file was in a directory, and it is said to be in memory")
			}
			alerts := byNameless(w, pid)
			switch {
			case !last.Nameless && len(alerts) == 0:
			case last.Nameless && len(alerts) == 1 && alerts[0].Severity == detect.SeverityMedium:
				without++
			default:
				t.Fatalf("nameless %v with %d alert(s): %+v", last.Nameless, len(alerts), alerts)
			}
		})
	}
	t.Logf("removed at once, %d time(s): counted without a name %d time(s)", times, without)
}
