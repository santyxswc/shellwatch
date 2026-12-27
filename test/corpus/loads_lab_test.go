//go:build linux && (amd64 || arm64)

/*
 * @file loads_lab_test.go
 * @brief Runs every load as root next to the sensor, checks that the kernel really took what the script gave it,
 *        and compares what the sensor says with what the script declares. Only in the virtual machines of the lab.
 * @author Santiago Caicedo
 */

package corpus

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/test/labmodule"
)

// loadedModule is the name that the module of the loads has in the kernel. It
// is not the one of the escalations, which stays loaded while they run.
const loadedModule = "shellwatch_load"

// directoryOfRoot returns a new directory that is not under one where others
// write, as the one for temporary files is.
func directoryOfRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/", "shellwatch-loads-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // a directory that everybody may read, as that of the modules is
		t.Fatal(err)
	}
	return dir
}

// modulesOf builds what the loads are given: the module in a directory of
// root, and a tree laid out as the one of the modules of the running kernel,
// with the same module under extra and one that says it was built with the
// kernel under kernel.
func modulesOf(t *testing.T) (file, tree string) {
	t.Helper()
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	build := func(dir string, inTree bool) string {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // as above
			t.Fatal(err)
		}
		object, err := labmodule.Build(dir, labmodule.Variant{Name: loadedModule, InTree: inTree})
		if errors.Is(err, labmodule.ErrNotAThrowawayVM) || errors.Is(err, labmodule.ErrNotBuiltHere) {
			t.Skip(err)
		}
		if err != nil {
			t.Fatal(err)
		}
		return object
	}
	file = build(directoryOfRoot(t), false)
	tree = filepath.Join(directoryOfRoot(t), "modules", unix.ByteSliceToString(uts.Release[:]))
	build(filepath.Join(tree, "extra"), false)
	build(filepath.Join(tree, "kernel"), true)
	return file, tree
}

// asRoot runs a script with its arguments and returns its pid and what it
// printed.
func asRoot(t *testing.T, script string, args ...string) (pid int, printed string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), answer)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{script}, args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=" + benignPath, "LANG=C"}
	out, err := cmd.CombinedOutput()
	if cmd.Process == nil {
		t.Fatalf("start %s: %v", script, err)
	}
	return cmd.Process.Pid, strings.TrimSpace(string(out))
}

// memoryOfGuest says how much memory the machine has free, in pieces of which
// sizes, and what its kernel wrote about memory that it could not give. A
// script that fails with "Cannot allocate memory" in a virtual machine has its
// reason there, and nowhere else once the machine is gone.
func memoryOfGuest() string {
	var said strings.Builder
	if info, err := os.ReadFile("/proc/meminfo"); err == nil {
		for line := range strings.Lines(string(info)) {
			if strings.HasPrefix(line, "MemFree:") || strings.HasPrefix(line, "MemAvailable:") || strings.HasPrefix(line, "Shmem:") {
				said.WriteString(strings.Join(strings.Fields(line), " ") + "; ")
			}
		}
	}
	// One column for each size of a free piece, from one page up, each twice
	// the one before.
	if pieces, err := os.ReadFile("/proc/buddyinfo"); err == nil {
		said.WriteString("\nfree pieces by size:\n" + string(pieces))
	}
	// The log of the kernel, as far as it goes: a read never waits for more.
	log, err := unix.Open("/dev/kmsg", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return said.String()
	}
	defer unix.Close(log) //nolint:errcheck // read-only
	record := make([]byte, 8192)
	for {
		n, err := unix.Read(log, record)
		if errors.Is(err, unix.EPIPE) || errors.Is(err, unix.EINTR) {
			// A record that was written over while it was read: the next one.
			continue
		}
		if err != nil || n <= 0 {
			break
		}
		if line := string(record[:n]); strings.Contains(line, "allocation failure") || strings.Contains(line, "Out of memory") {
			said.WriteString("kernel: " + strings.TrimSpace(line) + "\n")
		}
	}
	return said.String()
}

func TestLoads(t *testing.T) {
	requireKernel(t)
	list, err := Loads()
	if err != nil {
		t.Fatal(err)
	}
	scripts := map[string][]byte{}
	for i := range list {
		scripts[list[i].Name+".sh"] = list[i].Script
	}
	if err := labmodule.Throwaway(); err != nil {
		t.Skip(err)
	}
	file, tree := modulesOf(t)
	l := open(t, detect.Options{}, scripts)

	var report strings.Builder
	report.WriteString("| Load | Expected | Measured |\n| --- | --- | --- |\n")
	for i := range list {
		load := &list[i]
		t.Run(load.Name, func(t *testing.T) {
			for _, tool := range load.Needs {
				if _, ok := find(tool); !ok {
					t.Skipf("%s is not installed", tool)
				}
			}
			l.settle(t)
			mark := l.mark()
			pid, printed := asRoot(t, filepath.Join(l.dir, load.Name+".sh"), file, tree)
			l.settle(t)
			if printed != "loaded" {
				t.Fatalf("the load did not work: it printed %q\n%s", printed, memoryOfGuest())
			}

			measured, why := "none", ""
			for _, a := range l.since(mark) {
				if !descends(&a, pid) {
					continue
				}
				if measured != "none" {
					t.Errorf("a second alert, by %s: %s", a.Rule, strings.Join(a.Reasons, "; "))
				}
				measured, why = "alert, "+a.Severity.String(), strings.Join(a.Reasons, "; ")
				if string(a.Rule) != load.Rule {
					t.Errorf("an alert by %s, want one by %q: %s", a.Rule, load.Rule, why)
				}
			}
			if measured != load.Expected() {
				t.Errorf("measured %s, want %s", measured, load.Expected())
			}
			t.Logf("%s: %s", measured, why)
			fmt.Fprintf(&report, "| `%s` | %s | %s |\n", load.Name, load.Expected(), measured)
		})
	}
	t.Log("\n" + report.String())
}
