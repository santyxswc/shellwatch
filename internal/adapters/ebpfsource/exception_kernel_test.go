//go:build linux && amd64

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

// underShell starts a shell that runs one program with the connection as its
// standard descriptors and then exits. The shell itself keeps ordinary
// descriptors, so only the program is what the detection looks for, and the
// program descends from the shell.
func underShell(t *testing.T, conn *os.File, name string) (cmd *exec.Cmd) {
	t.Helper()
	cmd = exec.Command(program(t, "sh"), "-c", program(t, name)+" <&3 >&3 2>&3; exit 0")
	cmd.ExtraFiles = []*os.File{conn}
	return cmd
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
	except := exceptions(t, fmt.Sprintf(`
  - id: true-under-a-shell
    rule: R1
    reason: the test starts it on a connection on purpose
    executable: %s
    descends_from: %s
`, program(t, "true"), program(t, "sh")))
	w := watchWith(t, Options{}, except)

	cmd := underShell(t, client, "true")
	w.untilExit(run(t, cmd))

	for _, a := range w.alerts {
		if a.Process.Comm == "true" {
			t.Errorf("an alert about the program the exception covers: %+v", a)
		}
	}
	if got := w.engine.Stats().Excepted; got != 1 {
		t.Errorf("%d signal(s) covered by an exception, want 1", got)
	}
	if hits := except.Hits(); len(hits) != 1 || hits[0].ID != "true-under-a-shell" || hits[0].Count != 1 {
		t.Errorf("hits = %+v, want the exception applied once", hits)
	}
}

func TestAnExceptionCoversOneProgramInOnePlace(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")

	t.Run("another program in the same place", func(t *testing.T) {
		except := exceptions(t, fmt.Sprintf(`
  - id: true-under-a-shell
    rule: R1
    reason: the test starts it on a connection on purpose
    executable: %s
    descends_from: %s
`, program(t, "true"), program(t, "sh")))
		w := watchWith(t, Options{}, except)

		// env prints its environment and exits. It is not the program the
		// exception names.
		cmd := underShell(t, client, "env")
		w.untilExit(run(t, cmd))

		found := false
		for _, a := range w.alerts {
			found = found || (a.Process.Comm == "env" && a.Rule == detect.DirectShell)
		}
		if !found {
			t.Errorf("no alert about env among %d: %+v", len(w.alerts), w.alerts)
		}
		if got := w.engine.Stats().Excepted; got != 0 {
			t.Errorf("%d signal(s) covered by an exception, want none", got)
		}
	})

	t.Run("the same program somewhere else", func(t *testing.T) {
		// The exception expects it below sleep, and nothing here descends
		// from sleep.
		except := exceptions(t, fmt.Sprintf(`
  - id: true-under-sleep
    rule: R1
    reason: the test wants an exception that does not apply
    executable: %s
    descends_from: %s
`, program(t, "true"), program(t, "sleep")))
		w := watchWith(t, Options{}, except)

		cmd := underShell(t, client, "true")
		w.untilExit(run(t, cmd))

		found := false
		for _, a := range w.alerts {
			found = found || (a.Process.Comm == "true" && a.Rule == detect.DirectShell)
		}
		if !found {
			t.Errorf("no alert about true among %d: %+v", len(w.alerts), w.alerts)
		}
		if hits := except.Hits(); hits[0].Count != 0 {
			t.Errorf("the exception applied %d time(s), want none", hits[0].Count)
		}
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
