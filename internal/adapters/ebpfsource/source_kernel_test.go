//go:build linux && (amd64 || arm64)

/*
 * @file source_kernel_test.go
 * @brief Integration tests against a real kernel: the programs must pass its verifier and report what happens.
 *        They need root, so they run inside a VM (`make test-vm`) and skip themselves everywhere else.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// kernelTestsEnv makes a missing privilege a failure instead of a skip. The VM
// and CI targets set it so a misconfigured job cannot pass by skipping.
const kernelTestsEnv = "SHELLWATCH_KERNEL_TESTS"

// requireKernel skips the test unless it can load programs into the kernel
// and the kernel can attach them. A kernel that is too old for that on this
// architecture is not a failure of every test: TestTheKernelAgreesWithTheFloor
// is the one that looks at it.
func requireKernel(t *testing.T) {
	t.Helper()
	requireRoot(t)
	if err := supported(); err != nil {
		t.Skip(err)
	}
}

// requireRoot skips the test unless it runs as root.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	if os.Getenv(kernelTestsEnv) != "" {
		t.Fatalf("%s is set but the test is not running as root", kernelTestsEnv)
	}
	t.Skip("needs root on a kernel with BTF; run `make test-vm`")
}

// recorder reads a source and remembers everything it returned, so a test can
// ask for events in any order.
type recorder struct {
	t    *testing.T
	src  *Source
	seen []domain.Event
}

// record gives the test a sensor with opts and reads it. With no options at
// all it is the standing sensor, started over; see sensor.
func record(t *testing.T, opts Options) *recorder {
	t.Helper()
	return &recorder{t: t, src: sensor(t, opts)}
}

// recordAlone is record with a sensor that only this test has; see alone.
func recordAlone(t *testing.T) *recorder {
	t.Helper()
	return &recorder{t: t, src: alone(t, Options{})}
}

// alone loads the programs with opts and detaches them when the test ends: a
// sensor that no other test has had. It is for a test that is about how a
// sensor starts or stops, that takes a program off its hook, that writes to
// the maps of the kernel side, or that looks at what a sensor counted since it
// was opened.
func alone(t *testing.T, opts Options) *Source {
	t.Helper()
	src, err := Open(opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := src.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return src
}

// wait returns the first event that matches, among those already read or
// those still to come.
func (r *recorder) wait(what string, match func(domain.Event) bool) domain.Event {
	r.t.Helper()
	for _, ev := range r.seen {
		if match(ev) {
			return ev
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		ev, err := r.src.Next(ctx)
		if err != nil {
			r.t.Fatalf("no %s among %d events: %v", what, len(r.seen), err)
		}
		r.seen = append(r.seen, ev)
		if match(ev) {
			return ev
		}
	}
}

// exec returns the exec event of pid.
func (r *recorder) exec(pid int) *domain.Exec {
	r.t.Helper()
	return r.wait(fmt.Sprintf("exec of pid %d", pid), func(ev domain.Event) bool {
		return ev.Kind == domain.KindExec && ev.Exec.Key.PID == pidOf(pid)
	}).Exec
}

// fork returns the fork event that created pid.
func (r *recorder) fork(pid int) *domain.Fork {
	r.t.Helper()
	return r.wait(fmt.Sprintf("fork of pid %d", pid), func(ev domain.Event) bool {
		return ev.Kind == domain.KindFork && ev.Fork.Key.PID == pidOf(pid)
	}).Fork
}

// exit returns the exit event of pid.
func (r *recorder) exit(pid int) *domain.Exit {
	r.t.Helper()
	return r.wait(fmt.Sprintf("exit of pid %d", pid), func(ev domain.Event) bool {
		return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
	}).Exit
}

// snapshot returns the startup description of pid.
func (r *recorder) snapshot(pid int) *domain.Snapshot {
	r.t.Helper()
	return r.wait(fmt.Sprintf("snapshot of pid %d", pid), func(ev domain.Event) bool {
		return ev.Kind == domain.KindSnapshot && ev.Snapshot.Key.PID == pidOf(pid)
	}).Snapshot
}

// pidOf converts a pid as the standard library gives it.
func pidOf(pid int) uint32 {
	return uint32(pid) //nolint:gosec // pids are positive
}

// selfKey returns the identity of this test process, taken from /proc: the
// kernel derives the start time shown there from the field the programs read.
func selfKey(t *testing.T) (pid uint32, ticks uint64) {
	t.Helper()
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatalf("read stat: %v", err)
	}
	ticks, ok := startTicks(string(stat))
	if !ok {
		t.Fatalf("unexpected stat format: %q", stat)
	}
	return pidOf(os.Getpid()), ticks
}

// stat returns what the kernel says about the file a path leads to.
func stat(t *testing.T, path string) *syscall.Stat_t {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return &st
}

// checkFile fails the test unless id is the file that path leads to.
//
// Only the inode number is compared with stat. The device the programs read is
// that of the superblock, while stat reports whatever the filesystem chooses
// to show: overlayfs and btrfs hand out other numbers there.
func checkFile(t *testing.T, what string, id domain.FileID, path string) {
	t.Helper()
	if want := stat(t, path).Ino; id.Ino != want || id.Dev == 0 {
		t.Errorf("%s = %+v, want inode %d of %s on a known device", what, id, want, path)
	}
}

// program returns the full path of a program this machine must have.
func program(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("find %s: %v", name, err)
	}
	return path
}

// run starts a command, waits for it and returns its pid.
func run(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", cmd.Path, err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Wait() // the tests look at the exit the kernel reports
	return pid
}

func TestExecIsReported(t *testing.T) {
	requireKernel(t)
	r := recordAlone(t)

	path := program(t, "true")
	before := time.Now()
	pid := run(t, exec.Command(path, "one", "two words", ""))

	ev := r.wait("exec", func(ev domain.Event) bool { return ev.Kind == domain.KindExec && ev.Exec.Key.PID == pidOf(pid) })
	got := ev.Exec

	if got.Filename != path || got.FilenameTruncated {
		t.Errorf("Filename = %q (truncated %v), want %q", got.Filename, got.FilenameTruncated, path)
	}
	if want := []string{path, "one", "two words", ""}; fmt.Sprint(got.Args) != fmt.Sprint(want) || len(got.Args) != len(want) || got.ArgsTruncated {
		t.Errorf("Args = %q (truncated %v), want %q", got.Args, got.ArgsTruncated, want)
	}
	if got.Comm != "true" {
		t.Errorf("Comm = %q, want %q", got.Comm, "true")
	}
	if want := uint32(os.Getuid()); got.UID != want || got.EUID != want { //nolint:gosec // uids are non-negative
		t.Errorf("UID, EUID = %d, %d; want %d for both", got.UID, got.EUID, want)
	}
	if got.KernelThread {
		t.Error("KernelThread is set for a program")
	}

	// The image is identified by what the path leads to, not by the path.
	checkFile(t, "Exe", got.Exe, path)
	st := stat(t, path)
	if got.ExeOwner != st.Uid || got.ExeMode != st.Mode {
		t.Errorf("ExeOwner, ExeMode = %d, %#o; stat says %d, %#o", got.ExeOwner, got.ExeMode, st.Uid, st.Mode)
	}
	if got.MntNS == 0 || got.PidNS == 0 {
		t.Errorf("MntNS, PidNS = %d, %d; want both known", got.MntNS, got.PidNS)
	}

	// The parent is this test process; its identity can be checked against
	// what /proc says about it.
	self, ticks := selfKey(t)
	if got.Parent.PID != self || got.Parent.StartNs/nsPerTick != ticks {
		t.Errorf("Parent = %+v, want pid %d started at tick %d", got.Parent, self, ticks)
	}
	if got.Key.StartNs <= got.Parent.StartNs {
		t.Errorf("child started at %d, not after its parent at %d", got.Key.StartNs, got.Parent.StartNs)
	}

	// The wall-clock conversion must land the event inside the test.
	const slack = 2 * time.Second
	if ev.Time.Before(before.Add(-slack)) || ev.Time.After(time.Now().Add(slack)) {
		t.Errorf("Time = %v, outside the test window starting at %v", ev.Time, before)
	}

	lost, err := r.src.Lost()
	if err != nil {
		t.Fatalf("Lost: %v", err)
	}
	if len(lost) != 0 {
		t.Errorf("Lost = %v, want nothing lost on an idle machine", lost)
	}
	if n := r.src.Undecodable(); n != 0 {
		t.Errorf("Undecodable = %d, want 0", n)
	}
}

func TestLongFilenameIsFlaggedAsTruncated(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	// A path longer than the record field, built from nested directories
	// because a single name cannot exceed 255 bytes.
	dir := t.TempDir()
	for len(dir) < 300 {
		dir += "/" + strings.Repeat("d", 100)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create directories: %v", err)
	}
	long := dir + "/prog"
	if err := os.Symlink(program(t, "true"), long); err != nil {
		t.Fatalf("link the program: %v", err)
	}

	got := r.exec(run(t, exec.Command(long)))
	if !got.FilenameTruncated {
		t.Errorf("FilenameTruncated is not set for a %d byte path", len(long))
	}
	if !strings.HasPrefix(long, got.Filename) || got.Filename == "" {
		t.Errorf("Filename = %q is not a prefix of the path that ran", got.Filename)
	}
}

func TestLongArgumentsAreFlaggedAsTruncated(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	path := program(t, "true")
	big := strings.Repeat("a", 2000)
	got := r.exec(run(t, exec.Command(path, "first", big, "never seen")))

	if !got.ArgsTruncated {
		t.Error("ArgsTruncated is not set for 2000 bytes of arguments")
	}
	if len(got.Args) != 3 || got.Args[0] != path || got.Args[1] != "first" {
		t.Fatalf("Args = %q, want the program, one whole argument and the start of the big one", got.Args)
	}
	if cut := got.Args[2]; cut == "" || !strings.HasPrefix(big, cut) {
		t.Errorf("the cut argument is %q, not a prefix of the one that was passed", cut)
	}
}

func TestScriptReportsItsInterpreter(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	sh := program(t, "sh")
	script := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(script, []byte("#!"+sh+"\nexit 0\n"), 0o700); err != nil { //nolint:gosec // a script has to be executable
		t.Fatal(err)
	}
	got := r.exec(run(t, exec.Command(script, "arg")))

	if got.Filename != script {
		t.Errorf("Filename = %q, want the script %q", got.Filename, script)
	}
	// What runs is the interpreter, and that is what the identity says.
	checkFile(t, "Exe", got.Exe, sh)
	if want := nameOfFile(t, sh); got.ExeName != want {
		t.Errorf("ExeName = %q, want %q, the name of the interpreter", got.ExeName, want)
	}
	if want := []string{sh, script, "arg"}; fmt.Sprint(got.Args) != fmt.Sprint(want) {
		t.Errorf("Args = %q, want %q", got.Args, want)
	}
}

// nameOfFile returns the name that the file a path leads to has in its
// directory, whatever links are on the way.
func nameOfFile(t *testing.T, path string) string {
	t.Helper()
	reached, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatalf("follow %s: %v", path, err)
	}
	return filepath.Base(reached)
}

// copyOf writes a copy of a program under another name and returns its path.
func copyOf(t *testing.T, path, name string) string {
	t.Helper()
	code, err := os.ReadFile(path) //nolint:gosec // a program of this machine
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(other, code, 0o700); err != nil { //nolint:gosec // a program has to be executable
		t.Fatal(err)
	}
	return other
}

func TestExecReportsTheNameOfTheFileThatRuns(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	path := program(t, "true")
	got := r.exec(run(t, exec.Command(path)))

	if want := nameOfFile(t, path); got.ExeName != want {
		t.Errorf("ExeName = %q, want %q", got.ExeName, want)
	}
}

func TestALinkOfAnotherNameDoesNotChangeTheNameOfTheFileThatRuns(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	sh := program(t, "sh")
	link := filepath.Join(t.TempDir(), "worker")
	if err := os.Symlink(sh, link); err != nil {
		t.Fatalf("link the program: %v", err)
	}
	got := r.exec(run(t, exec.Command(link, "-c", "exit 0")))

	if got.Filename != link {
		t.Errorf("Filename = %q, want the link %q", got.Filename, link)
	}
	if want := nameOfFile(t, sh); got.ExeName != want {
		t.Errorf("ExeName = %q, want %q, the name of the file the link leads to", got.ExeName, want)
	}
	checkFile(t, "Exe", got.Exe, sh)
}

// A copy is another file, and its name is the one it was given: this is the
// limit of a name, and what the identity of the file is for.
func TestACopyUnderAnotherNameHasThatName(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	other := copyOf(t, program(t, "true"), "worker")
	got := r.exec(run(t, exec.Command(other)))

	if got.ExeName != "worker" {
		t.Errorf("ExeName = %q, want the name of the copy", got.ExeName)
	}
}

// A hard link is one more name of the same file, and the name reported is the
// one that was executed: the kernel keeps no other.
func TestAHardLinkHasTheNameThatWasExecuted(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	first := copyOf(t, program(t, "true"), "first")
	second := filepath.Join(filepath.Dir(first), "second")
	if err := os.Link(first, second); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	got := r.exec(run(t, exec.Command(second)))

	if got.ExeName != "second" {
		t.Errorf("ExeName = %q, want the name of the link that was executed", got.ExeName)
	}
	checkFile(t, "Exe", got.Exe, first)
}

func TestANameOfAFileTooLongForTheRecordIsCut(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	long := strings.Repeat("n", 100)
	got := r.exec(run(t, exec.Command(copyOf(t, program(t, "true"), long))))

	if want := long[:63]; got.ExeName != want {
		t.Errorf("ExeName = %q (%d bytes), want the first 63 bytes of the name", got.ExeName, len(got.ExeName))
	}
}

func TestSetUserIDBitIsReported(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	data, err := os.ReadFile(program(t, "true"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "setuid-true")
	if err := os.WriteFile(path, data, 0o700); err != nil { //nolint:gosec // it has to be executable
		t.Fatal(err)
	}
	if err := os.Chown(path, 12345, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil { //nolint:gosec // the bit under test
		t.Fatal(err)
	}

	got := r.exec(run(t, exec.Command(path)))
	if got.ExeOwner != 12345 || got.ExeMode&syscall.S_ISUID == 0 {
		t.Errorf("ExeOwner, ExeMode = %d, %#o; want owner 12345 and the set-user-ID bit", got.ExeOwner, got.ExeMode)
	}
}

func TestForkAndExitAreReported(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})
	self, ticks := selfKey(t)

	pid := run(t, exec.Command(program(t, "sh"), "-c", "exit 3"))

	fork := r.fork(pid)
	if fork.Parent.PID != self || fork.Parent.StartNs/nsPerTick != ticks {
		t.Errorf("fork: Parent = %+v, want pid %d started at tick %d", fork.Parent, self, ticks)
	}
	// A new process is a copy of its parent: it still runs the parent's image.
	checkFile(t, "fork: Exe", fork.Exe, "/proc/self/exe")
	ran := r.exec(pid)
	if ran.Key != fork.Key {
		t.Errorf("exec has key %+v and fork %+v for the same process", ran.Key, fork.Key)
	}
	if ran.Exe == fork.Exe {
		t.Errorf("the image is still %+v after exec", ran.Exe)
	}
	exit := r.exit(pid)
	if exit.Proc != fork.Key || exit.ExitStatus() != 3 || exit.Signal() != 0 {
		t.Errorf("exit = %+v (status %d, signal %d), want key %+v and status 3", exit, exit.ExitStatus(), exit.Signal(), fork.Key)
	}
}

func TestExitBySignalIsReported(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	cmd := exec.Command(program(t, "sleep"), "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	r.exec(pid)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	if exit := r.exit(pid); exit.Signal() != uint8(syscall.SIGKILL) || exit.ExitStatus() != 0 {
		t.Errorf("exit code = %#x, want signal %d", exit.Code, syscall.SIGKILL)
	}
}

func TestThreadsAreNotProcesses(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})
	self, _ := selfKey(t)

	// Goroutines that lock their thread and block force the runtime to create
	// new threads, and ending a locked goroutine ends its thread.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			time.Sleep(20 * time.Millisecond)
		}()
	}
	wg.Wait()

	// Everything the threads caused is in the ring before this marker.
	r.exit(run(t, exec.Command(program(t, "true"))))

	for _, ev := range r.seen {
		if ev.Kind == domain.KindFork && ev.Fork.Key.PID == self {
			t.Errorf("a thread of the test was reported as a new process: %+v", ev.Fork)
		}
		if ev.Kind == domain.KindExit && ev.Exit.Proc.PID == self {
			t.Errorf("the end of a thread was reported as the end of the test process: %+v", ev.Exit)
		}
	}
}

func TestSnapshotDescribesRunningProcesses(t *testing.T) {
	requireKernel(t)
	self, ticks := selfKey(t)

	// One child that keeps running and one that has ended but was not reaped.
	// The program is run by the name it is found under, which may be a link:
	// some systems ship one binary that acts by the name it is called with.
	sleep := program(t, "sleep")
	image, err := filepath.EvalSymlinks(sleep)
	if err != nil {
		t.Fatal(err)
	}
	running := exec.Command(sleep, "60")
	if err := running.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = running.Process.Kill()
		_ = running.Wait()
	})
	zombie := exec.Command(program(t, "true"))
	if err := zombie.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = zombie.Wait() })
	time.Sleep(200 * time.Millisecond) // let both children get where they are going

	r := recordAlone(t)

	me := r.snapshot(int(self))
	if me.Key.StartNs/nsPerTick != ticks {
		t.Errorf("the test started at tick %d, the snapshot says %d", ticks, me.Key.StartNs/nsPerTick)
	}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	checkFile(t, "the test: Exe", me.Exe, "/proc/self/exe")
	if me.ExePath != exe {
		t.Errorf("the test: ExePath = %q, want %q", me.ExePath, exe)
	}

	child := r.snapshot(running.Process.Pid)
	if child.Parent != me.Key || child.Comm != "sleep" || child.ExePath != image {
		t.Errorf("child = %+v, want parent %+v, comm sleep and path %q", child, me.Key, image)
	}
	checkFile(t, "child: Exe", child.Exe, image)

	if first := r.snapshot(1); !first.Parent.IsZero() || first.KernelThread {
		t.Errorf("pid 1 = %+v, want a process with no parent", first)
	}
	if kthreadd := r.snapshot(2); !kthreadd.KernelThread || !kthreadd.Exe.IsZero() || kthreadd.ExePath != "" {
		t.Errorf("pid 2 = %+v, want a kernel thread with no image", kthreadd)
	}

	// Everything from the snapshot is served before this marker.
	r.exit(run(t, exec.Command(program(t, "true"))))
	snapshots := make(map[uint32]int)
	for _, ev := range r.seen {
		if ev.Kind == domain.KindSnapshot {
			snapshots[ev.Snapshot.Key.PID]++
		}
	}
	if n := snapshots[pidOf(zombie.Process.Pid)]; n != 0 {
		t.Errorf("a process that had already ended is in the snapshot %d time(s)", n)
	}
	for pid, n := range snapshots {
		if n != 1 {
			t.Errorf("pid %d is in the snapshot %d times", pid, n)
		}
	}
}

func TestCgroupsAreFollowed(t *testing.T) {
	requireKernel(t)

	// A mount of the unified hierarchy that belongs to the test, so it does not
	// depend on how the machine is set up.
	root := t.TempDir()
	if err := unix.Mount("none", root, "cgroup2", 0, ""); err != nil {
		t.Fatalf("mount the unified cgroup hierarchy: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(root, unix.MNT_DETACH) })
	ino := func(path string) uint64 {
		t.Helper()
		return stat(t, path).Ino
	}

	r := record(t, Options{CgroupRoot: root})

	top := r.wait("the root group", func(ev domain.Event) bool { return ev.Kind == domain.KindCgroup && ev.Cgroup.Path == "/" }).Cgroup
	if !top.Existing || top.ID != ino(root) {
		t.Errorf("root group = %+v, want an existing group with id %d", top, ino(root))
	}

	name := fmt.Sprintf("shellwatch-test-%d", os.Getpid())
	dir := filepath.Join(root, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	id := ino(dir)
	made := r.wait("the new group", func(ev domain.Event) bool { return ev.Kind == domain.KindCgroup && ev.Cgroup.Path == "/"+name }).Cgroup
	if made.Existing || made.PathTruncated || made.ID != id {
		t.Errorf("new group = %+v, want a group seen being created with id %d", made, id)
	}

	// A process born inside the group reports the id of the group.
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program(t, "true"))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	pid := run(t, cmd)
	_ = unix.Close(fd)
	if got := r.fork(pid).CgroupID; got != id {
		t.Errorf("fork: CgroupID = %d, want %d", got, id)
	}
	if got := r.exec(pid).CgroupID; got != id {
		t.Errorf("exec: CgroupID = %d, want %d", got, id)
	}
	r.exit(pid)

	// The kernel may take a moment to see the group empty.
	for i := 0; ; i++ {
		err := os.Remove(dir)
		if err == nil {
			break
		}
		if i == 50 {
			t.Fatalf("remove the group: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.wait("the removal of the group", func(ev domain.Event) bool { return ev.Kind == domain.KindCgroupGone && ev.CgroupGone.ID == id })
}

func TestLossIsReported(t *testing.T) {
	requireKernel(t)
	// One page: room for a handful of records.
	r := record(t, Options{RingBytes: 4096})

	path := program(t, "true")
	for range 40 {
		run(t, exec.Command(path))
	}

	loss := r.wait("a loss event", func(ev domain.Event) bool { return ev.Kind == domain.KindLoss }).Loss
	if loss.Total() == 0 {
		t.Fatalf("a loss event that lost nothing: %+v", loss)
	}
	total, err := r.src.Lost()
	if err != nil {
		t.Fatal(err)
	}
	var sum uint64
	for _, n := range total {
		sum += n
	}
	if sum < loss.Total() {
		t.Errorf("the counters say %d records were lost, the event says %d", sum, loss.Total())
	}

	// A second look reports only what was lost since the first.
	for _, ev := range r.seen {
		if ev.Kind == domain.KindLoss && ev.Loss != loss && ev.Loss.Total() == 0 {
			t.Errorf("an empty loss event: %+v", ev.Loss)
		}
	}
}
