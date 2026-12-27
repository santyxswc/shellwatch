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
				t.Fatalf("the load did not work: it printed %q", printed)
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
