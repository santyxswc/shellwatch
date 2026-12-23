//go:build linux && amd64

/*
 * @file creds_kernel_test.go
 * @brief Integration tests of the changes of credentials: every way the kernel has to make a process root, or to
 *        give it capabilities, is taken for real, and each must be reported with what allowed it and raise no alert.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// nobodyUID is an ordinary user of the tests. It needs no entry anywhere.
const nobodyUID = 12345

// credsEnv names the change of credentials that a copy of this test binary is
// to make on itself. See TestMain.
const credsEnv = "SHELLWATCH_TEST_CREDS"

// The changes a copy of the test binary can make.
const (
	actDrop    = "drop"    // give up root for good
	actRestore = "restore" // give it up, keep it as the saved id, take it back
	actCapable = "capable" // give it up but for CAP_SETUID, take it back with that
)

// changeCreds makes one change on the calling process and ends it. The calls
// are made on one thread, without the help of the standard library, which
// would repeat them on every other thread.
func changeCreds(act string) {
	runtime.LockOSThread()
	const keep = ^uintptr(0)
	setresuid := func(r, e, s uintptr) {
		if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, r, e, s); errno != 0 {
			fmt.Fprintf(os.Stderr, "%s: setresuid: %v\n", act, errno)
			os.Exit(1)
		}
	}
	switch act {
	case actDrop:
		setresuid(nobodyUID, nobodyUID, nobodyUID)
	case actRestore:
		setresuid(nobodyUID, nobodyUID, 0)
		setresuid(keep, 0, keep)
	case actCapable:
		if err := unix.Prctl(unix.PR_SET_KEEPCAPS, 1, 0, 0, 0); err != nil {
			fmt.Fprintf(os.Stderr, "%s: keep the capabilities: %v\n", act, err)
			os.Exit(1)
		}
		setresuid(nobodyUID, nobodyUID, nobodyUID)
		hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		sets := [2]unix.CapUserData{{Effective: 1 << unix.CAP_SETUID, Permitted: 1 << unix.CAP_SETUID}}
		if err := unix.Capset(&hdr, &sets[0]); err != nil {
			fmt.Fprintf(os.Stderr, "%s: capset: %v\n", act, err)
			os.Exit(1)
		}
		setresuid(0, 0, 0)
	default:
		fmt.Fprintf(os.Stderr, "unknown change %q\n", act)
		os.Exit(1)
	}
	os.Exit(0)
}

// changing returns the command that has a copy of the test binary make a
// change of credentials. The copy is where everyone can reach it: the root of
// a user namespace has no power over the directories of a user that the
// namespace does not know.
func changing(t *testing.T, act string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(launcher(t))
	cmd.Env = append(os.Environ(), credsEnv+"="+act)
	cmd.Stderr = os.Stderr
	return cmd
}

// changes runs a command to its end, which must be a success, and returns the
// changes of credentials reported about it. None may raise an alert.
func changes(t *testing.T, cmd *exec.Cmd) []*domain.Creds {
	t.Helper()
	w := watch(t)
	pid := run(t, cmd)
	if !cmd.ProcessState.Success() {
		t.Fatalf("%s: %v", cmd.Path, cmd.ProcessState)
	}
	var got []*domain.Creds
	w.until(fmt.Sprintf("exit of pid %d", pid), func(ev domain.Event) bool {
		if ev.Kind == domain.KindCreds && ev.Creds.Key.PID == pidOf(pid) {
			got = append(got, ev.Creds)
		}
		return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
	})
	for _, a := range w.about(pid) {
		t.Errorf("a change the kernel allows raised %s: %q", a.Rule, a.Reasons)
	}
	return got
}

// onlyChange is changes for a command that must be reported once.
func onlyChange(t *testing.T, cmd *exec.Cmd) *domain.Creds {
	t.Helper()
	got := changes(t, cmd)
	if len(got) != 1 {
		t.Fatalf("%d changes of credentials reported, want 1: %+v", len(got), got)
	}
	return got[0]
}

// publicTrue returns the path of a public copy of the program true.
func publicTrue(t *testing.T) string {
	t.Helper()
	return publicCopy(t, "true")
}

// publicCopy returns the path of a copy of a program, owned by root, that
// every user can execute and that may give privileges to who does.
//
// It is put in a file system of its own. The VM mounts all of its own with
// nosuid, and there the kernel ignores the set-user-ID bit and the
// capabilities of a file.
func publicCopy(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(program(t, name))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "shellwatch-creds-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := unix.Mount("shellwatch-test", dir, "tmpfs", unix.MS_NODEV, "mode=0755,size=32m"); err != nil {
		t.Fatalf("mount a file system that honours set-user-ID: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(dir, unix.MNT_DETACH); err != nil {
			t.Errorf("unmount %s: %v", dir, err)
		}
	})
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// asNobody has a command run as the ordinary user of the tests.
func asNobody(cmd *exec.Cmd) *exec.Cmd {
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobodyUID, Gid: nobodyUID}}
	return cmd
}

func TestExecutionOfASetUserIDProgramIsReportedWithThatProgram(t *testing.T) {
	requireKernel(t)
	path := publicTrue(t)
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	got := onlyChange(t, asNobody(exec.Command(path)))
	if !got.InExec {
		t.Error("InExec is not set")
	}
	checkFile(t, "Exe", got.Exe, path)
	checkFile(t, "Program", got.Program.File, path)
	if p := got.Program; p.Owner != 0 || p.Mode&domain.ModeSetUID == 0 || p.RunsAs != 0 || got.ProgramUnknown {
		t.Errorf("Program = %+v, unknown = %v; want one of root with the set-user-ID bit", p, got.ProgramUnknown)
	}
	if o := got.Old; o.UID != nobodyUID || o.EUID != nobodyUID || o.SUID != nobodyUID || o.FSUID != nobodyUID || o.Permitted != 0 {
		t.Errorf("Old = %+v, want user %d with no capability", o, nobodyUID)
	}
	n := got.New
	if n.UID != nobodyUID || n.EUID != 0 || n.SUID != 0 || n.FSUID != 0 {
		t.Errorf("New = %+v, want root in every id but the real one", n)
	}
	if !n.Effective.Has(domain.CapSetUID) || !n.Permitted.Has(domain.CapSetUID) {
		t.Errorf("New = %+v, want the capabilities of root", n)
	}
	if n.GID != nobodyUID || n.EGID != nobodyUID || n.SGID != nobodyUID || n.FSGID != nobodyUID {
		t.Errorf("New = %+v, want group %d", n, nobodyUID)
	}
	if n.UserNSLevel != 0 || !n.MapsRoot || n.UserNS == 0 {
		t.Errorf("New = %+v, want the initial user namespace", n)
	}
}

func TestExecutionOfAProgramWithFileCapabilitiesIsReported(t *testing.T) {
	requireKernel(t)
	path := publicTrue(t)
	// struct vfs_cap_data, revision 2: the flags, then the permitted and the
	// inheritable set in two halves.
	var attr [20]byte
	binary.LittleEndian.PutUint32(attr[0:], 0x02000000|1)
	binary.LittleEndian.PutUint32(attr[4:], 1<<unix.CAP_NET_RAW)
	binary.LittleEndian.PutUint32(attr[12:], 1<<(unix.CAP_BPF-32))
	if err := unix.Setxattr(path, "security.capability", attr[:], 0); err != nil {
		t.Fatalf("give the program capabilities: %v", err)
	}

	got := onlyChange(t, asNobody(exec.Command(path)))
	want := domain.CapSet(1<<unix.CAP_NET_RAW | 1<<unix.CAP_BPF)
	if !got.InExec || got.New.Effective != want || got.New.Permitted != want || got.Old.Permitted != 0 {
		t.Errorf("InExec = %v, Old = %+v, New = %+v; want %v gained in an execution", got.InExec, got.Old, got.New, want.List())
	}
	if got.New.EUID != nobodyUID {
		t.Errorf("New.EUID = %d, want %d", got.New.EUID, nobodyUID)
	}
	checkFile(t, "Program", got.Program.File, path)
	if got.Program.RunsAs != nobodyUID {
		t.Errorf("Program.RunsAs = %d, want %d: the file has no set-user-ID bit", got.Program.RunsAs, nobodyUID)
	}
}

// A format registered with the flag C runs with the privileges of the file,
// and the image is the interpreter. An emulator of another architecture is
// registered this way so that sudo works under it.
func TestAnInterpretedSetUserIDProgramIsReportedWithTheFileAndNotTheInterpreter(t *testing.T) {
	requireKernel(t)
	interpreter := publicTrue(t)
	path := filepath.Join(filepath.Dir(interpreter), "foreign")
	if err := os.WriteFile(path, []byte("SHELLWATCHTEST\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	formats := t.TempDir()
	if err := unix.Mount("shellwatch-test", formats, "binfmt_misc", 0, ""); err != nil {
		t.Skipf("this kernel has no binfmt_misc: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(formats, unix.MNT_DETACH) })
	entry := filepath.Join(formats, "shellwatch-test")
	rule := ":shellwatch-test:M::SHELLWATCHTEST::" + interpreter + ":C"
	if err := os.WriteFile(filepath.Join(formats, "register"), []byte(rule), 0); err != nil {
		t.Fatalf("register the format: %v", err)
	}
	t.Cleanup(func() { _ = os.WriteFile(entry, []byte("-1"), 0) })

	got := onlyChange(t, asNobody(exec.Command(path)))
	checkFile(t, "Exe", got.Exe, interpreter)
	checkFile(t, "Program", got.Program.File, path)
	if !got.InExec || got.New.EUID != 0 || got.ExeMode&domain.ModeSetUID != 0 || got.Program.Mode&domain.ModeSetUID == 0 {
		t.Errorf("InExec = %v, New = %+v, ExeMode = %#o, Program = %+v; want root on account of the file, not of the interpreter",
			got.InExec, got.New, got.ExeMode, got.Program)
	}
}

// On a mount that maps ids a file can belong to root and be written on disk
// as the file of somebody else.
func TestASetUserIDProgramOnAMountThatMapsIDsIsReportedWithTheUserItRunsAs(t *testing.T) {
	requireKernel(t)
	const onDisk = 30000
	path := publicTrue(t)
	if err := os.Chown(path, onDisk, onDisk); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	// The map of the mount is that of a user namespace, which lives as long
	// as somebody is in it.
	ids := []syscall.SysProcIDMap{{ContainerID: onDisk, HostID: 0, Size: 1}}
	holder := exec.Command(program(t, "sleep"), "60")
	holder.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: ids, GidMappings: ids}
	if err := holder.Start(); err != nil {
		t.Fatalf("make a user namespace: %v", err)
	}
	t.Cleanup(func() { _ = holder.Process.Kill(); _ = holder.Wait() })
	ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/user", holder.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()

	tree, err := unix.OpenTree(unix.AT_FDCWD, filepath.Dir(path), unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		t.Fatalf("copy the mount: %v", err)
	}
	defer unix.Close(tree)
	attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(ns.Fd())}
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &attr); err != nil {
		t.Skipf("this kernel does not map the ids of a tmpfs: %v", err)
	}
	mapped, err := os.MkdirTemp("", "shellwatch-mapped-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(mapped) })
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, mapped, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		t.Fatalf("mount it with its ids mapped: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(mapped, unix.MNT_DETACH) })

	got := onlyChange(t, asNobody(exec.Command(filepath.Join(mapped, filepath.Base(path)))))
	if p := got.Program; !got.InExec || got.New.EUID != 0 || p.Owner != onDisk || p.RunsAs != 0 {
		t.Errorf("InExec = %v, New = %+v, Program = %+v; want a file of %d on disk that runs as root", got.InExec, got.New, p, onDisk)
	}
}

func TestGivingUpRootIsNotReported(t *testing.T) {
	requireKernel(t)
	if got := changes(t, changing(t, actDrop)); len(got) != 0 {
		t.Errorf("reported %+v, want nothing", got)
	}
}

func TestTakingRootBackFromTheSavedIDIsReportedWithIt(t *testing.T) {
	requireKernel(t)
	got := onlyChange(t, changing(t, actRestore))
	if o := got.Old; got.InExec || o.UID != nobodyUID || o.EUID != nobodyUID || o.SUID != 0 {
		t.Errorf("InExec = %v, Old = %+v; want user %d with root as the saved id, outside an execution", got.InExec, o, nobodyUID)
	}
	if n := got.New; n.UID != nobodyUID || n.EUID != 0 || n.FSUID != 0 {
		t.Errorf("New = %+v, want root as the effective id only", n)
	}
}

func TestTakingRootWithTheCapabilityIsReportedWithIt(t *testing.T) {
	requireKernel(t)
	got := onlyChange(t, changing(t, actCapable))
	if o := got.Old; o.UID != nobodyUID || o.EUID != nobodyUID || o.SUID != nobodyUID ||
		o.Effective != 1<<domain.CapSetUID || o.Permitted != 1<<domain.CapSetUID || !o.MapsRoot {
		t.Errorf("Old = %+v, want user %d with CAP_SETUID and nothing else", o, nobodyUID)
	}
	if n := got.New; n.UID != 0 || n.EUID != 0 || n.SUID != 0 || n.FSUID != 0 {
		t.Errorf("New = %+v, want root in every id", n)
	}
}

func TestRootOfItsOwnUserNamespaceIsNotReported(t *testing.T) {
	requireKernel(t)
	const restricted = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
	if value, err := os.ReadFile(restricted); err == nil && strings.TrimSpace(string(value)) != "0" {
		t.Skipf("this system does not let an ordinary user be root in a namespace: %s is %s", restricted, value)
	}
	if got := changes(t, asNobody(exec.Command(program(t, "unshare"), "--map-root-user", program(t, "true")))); len(got) != 0 {
		t.Errorf("reported %+v, want nothing: that root is an ordinary user outside", got)
	}
}

func TestAUserNamespaceThatHasTheRootOfTheMachineIsReportedAsSuch(t *testing.T) {
	requireKernel(t)
	// The kernel keeps a map of more than five ranges in another form.
	few := []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: 65536}}
	many := []syscall.SysProcIDMap{{ContainerID: nobodyUID, HostID: nobodyUID, Size: 1}}
	for id := 20001; id <= 20006; id++ {
		many = append(many, syscall.SysProcIDMap{ContainerID: id, HostID: id, Size: 1})
	}
	many = append(many, syscall.SysProcIDMap{ContainerID: 0, HostID: 0, Size: 1})

	for name, ids := range map[string][]syscall.SysProcIDMap{"one range": few, "eight ranges": many} {
		t.Run(name, func(t *testing.T) {
			cmd := changing(t, actRestore)
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: ids, GidMappings: few}
			got := onlyChange(t, cmd)
			if o := got.Old; o.UserNSLevel != 1 || !o.MapsRoot || o.UserNS == 0 || o.EUID != nobodyUID {
				t.Errorf("Old = %+v, want user %d in a namespace one deep where root has an id", o, nobodyUID)
			}
		})
	}
}

// The kernel skips a tracing program that is already running on the same CPU,
// so some changes of credentials can go unseen when many processes make them
// at once. They are noticed later, as credentials that nobody installed, and
// none may raise an alert.
func TestManyChangesAtOnceAreNotTakenForTampering(t *testing.T) {
	requireKernel(t)
	setuid := publicTrue(t)
	if err := os.Chmod(setuid, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	self := launcher(t)
	w := watch(t)

	const workers, rounds = 16, 100
	var group sync.WaitGroup
	for n := range workers {
		group.Go(func() {
			for i := range rounds {
				cmd := asNobody(exec.Command(setuid))
				if act := []string{"", actDrop, actRestore, actCapable}[(n+i)%4]; act != "" {
					cmd = exec.Command(self)
					cmd.Env = append(os.Environ(), credsEnv+"="+act)
				}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%s: %v: %s", cmd.Path, err, out)
				}
			}
		})
	}
	// The end of one more process, started after all the others are over, says
	// that everything before it has been read.
	var last atomic.Int64
	go func() {
		group.Wait()
		cmd := exec.Command("true")
		if err := cmd.Start(); err != nil {
			t.Errorf("run the marker: %v", err)
			return
		}
		last.Store(int64(cmd.Process.Pid))
		_ = cmd.Wait()
	}()

	// The events are read while the processes run, or the ring would fill up.
	changes, late, ended := 0, 0, make(map[uint32]bool)
	w.until("exit of the marker", func(ev domain.Event) bool {
		switch ev.Kind {
		case domain.KindCreds:
			changes++
			// The hook was skipped, and the change noticed afterwards.
			if ev.Creds.Found {
				late++
			}
			if ev.Creds.InPlace {
				t.Errorf("a change was taken for credentials written over: %+v", ev.Creds)
			}
		case domain.KindFork:
			delete(ended, ev.Fork.Key.PID)
		case domain.KindExit:
			ended[ev.Exit.Proc.PID] = true
		default:
		}
		marker := last.Load()
		return marker != 0 && ended[pidOf(int(marker))]
	})
	if want := workers * rounds * 3 / 4; changes < want*9/10 {
		t.Errorf("%d changes of credentials reported, want about %d", changes, want)
	}
	t.Logf("%d changes reported of the %d made, %d of them late", changes, workers*rounds*3/4, late)
	for name, prog := range map[string]*ebpf.Program{
		"sched_process_fork":            w.src.objs.SwFork,
		"sched_process_exec":            w.src.objs.SwExec,
		"sched_process_exit":            w.src.objs.SwExit,
		"security_bprm_creds_for_exec":  w.src.objs.SwExecPrepares,
		"security_bprm_creds_from_file": w.src.objs.SwExecCreds,
		"commit_creds":                  w.src.objs.SwCreds,
	} {
		stats, err := prog.Stats()
		if err != nil {
			t.Errorf("read how often %s was skipped: %v", name, err)
		} else if stats.RecursionMisses != 0 {
			t.Logf("the kernel skipped %s %d times", name, stats.RecursionMisses)
		}
	}
	for _, a := range w.alerts {
		if a.Rule == detect.UnearnedPrivilege || a.Rule == detect.TamperedCredentials {
			t.Errorf("%s about %s: %q", a.Rule, a.Process.Comm, a.Reasons)
		}
	}
}

// The process executes two programs, and the second has the set-user-ID bit:
// what is noted down about the first must not be taken for the second.
func TestAHookThatIsSkippedRaisesNothingAboutASetUserIDProgram(t *testing.T) {
	requireKernel(t)
	path := publicTrue(t)
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	for name, skipped := range map[string]func(*Source) *ebpf.Program{
		"none":                          func(*Source) *ebpf.Program { return nil },
		"security_bprm_creds_for_exec":  func(s *Source) *ebpf.Program { return s.objs.SwExecPrepares },
		"security_bprm_creds_from_file": func(s *Source) *ebpf.Program { return s.objs.SwExecCreds },
		"commit_creds":                  func(s *Source) *ebpf.Program { return s.objs.SwCreds },
	} {
		t.Run(name, func(t *testing.T) {
			w := watch(t)
			cmd := asNobody(exec.Command(program(t, "sh"), "-c", `read -r _; exec "$0"`, path))
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pid := cmd.Process.Pid
			w.until("execution of the shell", func(ev domain.Event) bool {
				return ev.Kind == domain.KindExec && ev.Exec.Key.PID == pidOf(pid)
			})
			if prog := skipped(w.src); prog != nil {
				detach(t, w.src, prog)
			}
			if _, err := stdin.Write([]byte("\n")); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}

			reported := 0
			w.until("exit of the program", func(ev domain.Event) bool {
				if ev.Kind == domain.KindCreds && ev.Creds.Key.PID == pidOf(pid) {
					reported++
				}
				return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
			})
			if reported != 1 {
				t.Errorf("the change was reported %d times, want once", reported)
			}
			if alerts := w.about(pid); len(alerts) != 0 {
				t.Errorf("a legitimate execution raised an alert: %+v", alerts)
			}
		})
	}
}

// detach takes one program off its hook, which is what the process under test
// would see if the kernel skipped it.
func detach(t *testing.T, src *Source, prog *ebpf.Program) {
	t.Helper()
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	for i, l := range src.links {
		about, err := l.Info()
		if err != nil {
			t.Fatal(err)
		}
		if about.Program != id {
			continue
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		src.links = slices.Delete(src.links, i, i+1)
		return
	}
	t.Fatalf("%s is not attached", info.Name)
}

// Nothing can make the kernel skip a program on purpose, so the note that it
// keeps about a process is rewritten to what it would say if it had. The
// process runs a set-user-ID program and really has the credentials of root.
func TestAMissedInstallationIsJudgedByWhatTheExecutionPrepared(t *testing.T) {
	requireKernel(t)
	path := publicCopy(t, "cat")
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	for name, prepared := range map[string]bool{
		"they are what the execution prepared": true,
		"they are something else":              false,
	} {
		t.Run(name, func(t *testing.T) {
			w := watch(t)
			cmd := asNobody(exec.Command(path))
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pid := pidOf(cmd.Process.Pid)
			w.until("execution of the program", func(ev domain.Event) bool {
				return ev.Kind == domain.KindExec && ev.Exec.Key.PID == pid
			})

			missInstallation(t, w.src.objs.SwTaskNotes, cmd.Process.Pid, prepared)
			if err := stdin.Close(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}

			var found []*domain.Creds
			w.until("exit of the program", func(ev domain.Event) bool {
				if ev.Kind == domain.KindCreds && ev.Creds.Found {
					found = append(found, ev.Creds)
				}
				return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pid
			})
			if len(found) != 1 {
				t.Fatalf("%d records of credentials that nobody installed, want 1: %+v", len(found), found)
			}
			c := found[0]
			if c.InPlace || c.InExec != prepared || c.New.EUID != 0 || c.Old.EUID != nobodyUID {
				t.Errorf("the record is not what was prepared: %+v", c)
			}
			if prepared {
				if c.Program.Mode&domain.ModeSetUID == 0 || c.Program.RunsAs != 0 {
					t.Errorf("the program is %+v, want the set-user-ID one of root", c.Program)
				}
				if alerts := w.about(cmd.Process.Pid); len(alerts) != 0 {
					t.Errorf("an installation that was missed raised an alert: %+v", alerts)
				}
				return
			}
			if a := w.one(cmd.Process.Pid); a.Rule != detect.TamperedCredentials {
				t.Errorf("the alert is of %s, want %s: %q", a.Rule, detect.TamperedCredentials, a.Reasons)
			}
		})
	}
}

// missInstallation has the note about a process say that the last credentials
// installed on it are those of the ordinary user of the tests, in another
// object, and that the execution prepared the ones it has now, or did not.
func missInstallation(t *testing.T, notes *ebpf.Map, pid int, prepared bool) {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	key := int32(fd)

	var note shellwatchSwTaskNote
	if err := notes.Lookup(key, &note); err != nil {
		t.Fatalf("read the note about the process: %v", err)
	}
	if note.ExecCred != 1 {
		t.Errorf("the note still has %#x as prepared, after it was installed", note.ExecCred)
	}
	if prepared {
		note.ExecCred = note.Cred
	}
	note.Cred = 8
	note.Known.Euid, note.Known.Suid, note.Known.Fsuid = nobodyUID, nobodyUID, nobodyUID
	note.Known.CapEffective, note.Known.CapPermitted = 0, 0
	if err := notes.Update(key, &note, ebpf.UpdateExist); err != nil {
		t.Fatalf("write the note about the process: %v", err)
	}
}
