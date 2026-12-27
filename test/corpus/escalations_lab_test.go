//go:build linux && (amd64 || arm64)

/*
 * @file escalations_lab_test.go
 * @brief Runs every escalation as an ordinary user next to the sensor, checks that it really gives what root has,
 *        and compares what the sensor says with what the script declares. Only in the virtual machines of the lab.
 * @author Santiago Caicedo
 */

package corpus

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/test/labmodule"
	"github.com/santyxswc/shellwatch/test/labsetuid"
)

// ordinaryUser is who runs the escalations. It needs no entry anywhere.
const ordinaryUser = 12345

// secretOf writes a file that only root can read, in a directory that every
// user can enter, and returns its path and what is in it.
func secretOf(t *testing.T, dir string) (file, secret string) {
	t.Helper()
	secret = rand.Text()
	file = filepath.Join(dir, "secret")
	if err := os.WriteFile(file, []byte(secret+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	return file, secret
}

// asOrdinaryUser runs a script with its arguments as the ordinary user and
// returns its pid and what it printed.
func asOrdinaryUser(t *testing.T, script string, args ...string) (pid int, printed string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), answer)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{script}, args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=" + benignPath, "LANG=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: ordinaryUser, Gid: ordinaryUser}}
	out, err := cmd.CombinedOutput()
	if cmd.Process == nil {
		t.Fatalf("start %s: %v", script, err)
	}
	return cmd.Process.Pid, strings.TrimSpace(string(out))
}

// keepHelpers puts back what the kernel is set up to start by itself when the
// test ends, for an escalation that changed it and did not get to undo it.
func keepHelpers(t *testing.T) {
	t.Helper()
	for _, name := range []string{"modprobe", "core_pattern"} {
		file := filepath.Join("/proc/sys/kernel", name)
		before, err := os.ReadFile(file) //nolint:gosec // a fixed path
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			now, err := os.ReadFile(file) //nolint:gosec // a fixed path
			if err == nil && !bytes.Equal(now, before) {
				err = os.WriteFile(file, before, 0)
			}
			if err != nil {
				t.Errorf("put %s back: %v", file, err)
			}
		})
	}
}

func TestEscalations(t *testing.T) {
	requireKernel(t)
	list, err := Escalations()
	if err != nil {
		t.Fatal(err)
	}
	scripts := map[string][]byte{"no-escalation.sh": []byte("#!/bin/sh\ncat \"$2\"\n")}
	for i := range list {
		scripts[list[i].Name+".sh"] = list[i].Script
	}

	module, err := labmodule.Load(t.TempDir())
	if errors.Is(err, labmodule.ErrNotAThrowawayVM) || errors.Is(err, labmodule.ErrNotBuiltHere) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := module.Unload(); err != nil {
			t.Error(err)
		}
	})
	l := open(t, detect.Options{}, scripts)
	file, secret := secretOf(t, l.dir)

	programs := filepath.Join(l.dir, "programs")
	if err := os.Mkdir(programs, 0o755); err != nil {
		t.Fatal(err)
	}
	program, err := labsetuid.Install(programs, ordinaryUser)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := program.Remove(); err != nil {
			t.Error(err)
		}
	})
	through := map[string]string{
		ThroughModule:  labmodule.Trigger,
		ThroughProgram: program.Path,
		ThroughPlanted: program.Planted,
		ThroughCapable: program.Capable,
	}

	// What the escalations prove is worth nothing if anyone can do it.
	if _, printed := asOrdinaryUser(t, filepath.Join(l.dir, "no-escalation.sh"), labmodule.Trigger, file); strings.Contains(printed, secret) {
		t.Fatal("an ordinary user can read the secret without any escalation")
	}

	var report strings.Builder
	report.WriteString("| Escalation | Expected | Measured |\n| --- | --- | --- |\n")
	for i := range list {
		e := &list[i]
		t.Run(e.Name, func(t *testing.T) {
			for _, tool := range e.Needs {
				if _, ok := find(tool); !ok {
					t.Skipf("%s is not installed", tool)
				}
			}
			keepHelpers(t)
			l.settle(t)
			mark := l.mark()
			pid, printed := asOrdinaryUser(t, filepath.Join(l.dir, e.Name+".sh"), through[e.Through], file)
			l.settle(t)
			if printed != secret {
				t.Fatalf("the escalation did not work: it printed %q", printed)
			}

			measured, why := "none", ""
			for _, a := range l.since(mark) {
				// What the kernel starts by itself descends from no process.
				if !descends(&a, pid) && a.Rule != detect.UnexpectedHelper {
					continue
				}
				measured, why = "alert, "+a.Severity.String(), strings.Join(a.Reasons, "; ")
				if string(a.Rule) != e.Rule {
					t.Errorf("an alert by %s, want one by %q: %s", a.Rule, e.Rule, why)
				}
			}
			if measured != e.Expected() {
				t.Errorf("measured %s, want %s", measured, e.Expected())
			}
			t.Logf("%s: %s", measured, why)
			fmt.Fprintf(&report, "| `%s` | %s | %s |\n", e.Name, e.Expected(), measured)
		})
	}
	t.Log("\n" + report.String())
}
