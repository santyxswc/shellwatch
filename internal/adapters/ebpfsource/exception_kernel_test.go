//go:build linux && (amd64 || arm64)

/*
 * @file exception_kernel_test.go
 * @brief End-to-end tests of exceptions: a file of exceptions is loaded as the sensor loads it, its paths are
 *        turned into the identities the kernel reports, and a program it covers raises nothing while the same
 *        program elsewhere, and another program in the same place, still do.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/adapters/config"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/test/labmachine"
)

// exceptions writes a file of exceptions and loads it the way the sensor does.
func exceptions(t *testing.T, body string) *detect.Exceptions {
	t.Helper()
	path := filepath.Join(t.TempDir(), "exceptions.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nexceptions:\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadExceptions(path, config.Options{})
	if err != nil {
		t.Fatalf("load the exceptions: %v", err)
	}
	if len(loaded.Skipped) != 0 {
		t.Fatalf("exceptions left out: %+v", loaded.Skipped)
	}
	return loaded.Set
}

// launchEnv names the program that a copy of this test binary is to start on
// the connection it was handed as descriptor 3. See TestMain.
const launchEnv = "SHELLWATCH_TEST_LAUNCH"

// TestMain lets a copy of the test binary act as a launcher: a program that
// keeps ordinary descriptors and starts another one with a connection as its
// standard descriptors, the way inetd does. The tests need one that does not
// depend on which shell /bin/sh is: some shells put a redirection in place
// before they create the process, and then it is a copy of the shell that is
// first seen with the connection.
//
// It also lets a copy change its own credentials, which no test can do in the
// process that runs the others, or run the code of a file. See changeCreds and
// useCode. One gives up its privileges: see useWithoutPrivileges. And one
// executes a program from a file with no name: see useImage.
func TestMain(m *testing.M) {
	labmachine.Hold()
	if how := os.Getenv(accountEnv); how != "" {
		useAccount(how, os.Getenv(accountFileEnv), os.Getenv(accountOtherEnv))
	}
	if target := os.Getenv(launchEnv); target != "" {
		conn := os.NewFile(3, "connection")
		cmd := exec.Command(target)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = conn, conn, conn
		_ = cmd.Run()
		os.Exit(0)
	}
	if mode := os.Getenv(giveUpEnv); mode != "" {
		useWithoutPrivileges(mode)
	}
	if act := os.Getenv(credsEnv); act != "" {
		changeCreds(act)
	}
	if act := os.Getenv(codeEnv); act != "" {
		useCode(act, os.Getenv(codeFileEnv))
	}
	if how := os.Getenv(imageEnv); how != "" {
		useImage(how, os.Getenv(imageFileEnv), os.Getenv(imageDirEnv))
	}
	if how := os.Getenv(loadEnv); how != "" {
		useLoad(how, os.Getenv(loadFileEnv))
	}
	os.Exit(runWithStanding(m))
}

// launcher returns the path of a copy of the test binary that belongs to
// whoever runs the tests, which is root, and that nobody else can write to: a
// program that an exception may name.
func launcher(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	// Not the directory of the test, which only root can enter: the program
	// must be reachable the way a system program is.
	dir, err := os.MkdirTemp("", "shellwatch-launcher-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "launcher")
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// launch has the launcher start a program on the connection, waits until the
// launcher is gone and returns the pid the launcher had.
func launch(t *testing.T, w *watcher, launcherPath string, conn *os.File, name string) int {
	t.Helper()
	cmd := exec.Command(launcherPath)
	cmd.Env = append(os.Environ(), launchEnv+"="+program(t, name))
	cmd.ExtraFiles = []*os.File{conn}
	pid := run(t, cmd)
	w.untilExit(pid)
	return pid
}

// below returns the alerts about processes that descend from pid.
func below(w *watcher, pid int) []detect.Alert {
	var found []detect.Alert
	for _, a := range w.alerts {
		for _, ancestor := range a.Lineage[1:] {
			if ancestor.Key.PID == pidOf(pid) {
				found = append(found, a)
				break
			}
		}
	}
	return found
}

// expected is the text of an exception for a program below another one.
func expected(id, executable, descendsFrom string) string {
	return fmt.Sprintf(`
  - id: %s
    rule: R1
    reason: the test starts it on a connection on purpose
    executable: %s
    descends_from: %s
`, id, executable, descendsFrom)
}

func TestPathResolvesToTheIdentityTheKernelReports(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	for _, name := range []string{"true", "sh"} {
		path := program(t, name)
		cmd := exec.Command(path)
		if name == "sh" {
			cmd.Args = append(cmd.Args, "-c", "exit 0")
		}
		got := r.exec(run(t, cmd))

		want, err := config.Resolve(path)
		if err != nil {
			t.Fatalf("resolve %s: %v", path, err)
		}
		// Device included: it is the device of the filesystem as the kernel
		// has it, which is not always the one stat shows.
		if got.Exe != want.File {
			t.Errorf("%s: the kernel reports %+v, the path resolves to %+v", path, got.Exe, want.File)
		}
		if got.ExeOwner != want.Owner || got.ExeMode != want.Mode {
			t.Errorf("%s: the kernel reports owner %d and mode %o, the path resolves to owner %d and mode %o",
				path, got.ExeOwner, got.ExeMode, want.Owner, want.Mode)
		}
	}
}

func TestProgramCoveredByAnExceptionRaisesNothing(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	from := launcher(t)
	except := exceptions(t, expected("true-under-the-launcher", program(t, "true"), from))
	w := watchWith(t, Options{}, except)

	pid := launch(t, w, from, client, "true")

	if got := below(w, pid); len(got) != 0 {
		t.Errorf("%d alert(s) below the launcher, want none: %+v", len(got), got)
	}
	if got := w.engine.Stats().Excepted; got != 1 {
		t.Errorf("%d signal(s) covered by an exception, want 1", got)
	}
	if hits := except.Hits(); len(hits) != 1 || hits[0].ID != "true-under-the-launcher" || hits[0].Count != 1 {
		t.Errorf("hits = %+v, want the exception applied once", hits)
	}
}

func TestAnExceptionCoversOneProgramInOnePlace(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	from := launcher(t)

	// alerted checks that the only alert below the launcher is about the
	// program it started, and that no exception applied.
	alerted := func(t *testing.T, w *watcher, except *detect.Exceptions, pid int, comm string) {
		t.Helper()
		got := below(w, pid)
		if len(got) != 1 || got[0].Process.Comm != comm || got[0].Rule != detect.DirectShell {
			t.Errorf("alerts below the launcher = %+v, want one of R1 about %s", got, comm)
		}
		if hits := except.Hits(); hits[0].Count != 0 {
			t.Errorf("the exception applied %d time(s), want none", hits[0].Count)
		}
	}

	t.Run("another program in the same place", func(t *testing.T) {
		except := exceptions(t, expected("true-under-the-launcher", program(t, "true"), from))
		w := watchWith(t, Options{}, except)
		// env prints its environment and exits. It is not the program the
		// exception names.
		alerted(t, w, except, launch(t, w, from, client, "env"), "env")
	})

	t.Run("the same program somewhere else", func(t *testing.T) {
		// The exception expects it below sleep, and nothing here descends
		// from sleep.
		except := exceptions(t, expected("true-under-sleep", program(t, "true"), program(t, "sleep")))
		w := watchWith(t, Options{}, except)
		alerted(t, w, except, launch(t, w, from, client, "true"), "true")
	})

	t.Run("below a program that root no longer owns", func(t *testing.T) {
		// The launcher belongs to root when the exceptions are loaded, and is
		// given away afterwards. What counts is what the kernel says about the
		// file that is running, each time.
		given := launcher(t)
		except := exceptions(t, expected("true-under-the-launcher", program(t, "true"), given))
		if err := os.Chown(given, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		w := watchWith(t, Options{}, except)
		alerted(t, w, except, launch(t, w, given, client, "true"), "true")
	})
}

func TestAnExceptionCanNameTheControlGroup(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")

	// A mount of the unified hierarchy that belongs to the test, with one group
	// in it.
	root := t.TempDir()
	if err := unix.Mount("none", root, "cgroup2", 0, ""); err != nil {
		t.Fatalf("mount the unified cgroup hierarchy: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(root, unix.MNT_DETACH) })
	name := fmt.Sprintf("shellwatch-exception-%d", os.Getpid())
	dir := filepath.Join(root, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The kernel may take a moment to see the group empty.
		for i := 0; i < 50 && os.Remove(dir) != nil; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	})
	group, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(group)

	except := exceptions(t, fmt.Sprintf(`
  - id: true-in-the-group
    rule: R1
    reason: the test starts it on a connection on purpose, inside this group
    executable: %s
    cgroup: /%s
`, program(t, "true"), name))
	w := watchWith(t, Options{CgroupRoot: root}, except)

	start := func(inGroup bool) int {
		cmd := exec.Command(program(t, "true"))
		cmd.Stdin, cmd.Stdout, cmd.Stderr = client, client, client
		if inGroup {
			cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: group}
		}
		pid := run(t, cmd)
		w.untilExit(pid)
		return pid
	}

	inside := start(true)
	if got := w.about(inside); len(got) != 0 {
		t.Errorf("%d alert(s) about the program inside the group, want none: %+v", len(got), got)
	}
	// The child is created inside the group still running the test, which the
	// exception does not name, so only the execution of true is covered.
	if hits := except.Hits(); hits[0].Count != 1 {
		t.Errorf("the exception applied %d time(s), want 1", hits[0].Count)
	}

	outside := start(false)
	if a := w.one(outside); a.Rule != detect.DirectShell {
		t.Errorf("alert = %+v, want R1 about the program outside the group", a)
	}
}
