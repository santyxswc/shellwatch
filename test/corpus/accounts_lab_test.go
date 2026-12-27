//go:build linux && (amd64 || arm64)

/*
 * @file accounts_lab_test.go
 * @brief Runs every edit as root next to the sensor, inside a tree that stands for the machine, checks that the
 *        file really says what the script wanted, and compares what the sensor says with what the script declares.
 *        Only in the virtual machines of the lab.
 * @author Santiago Caicedo
 */

package corpus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/test/labmachine"
	"github.com/santyxswc/shellwatch/test/labmodule"
)

// TestMain lets a copy of the test binary be the process that has the tree of
// the edits as its root directory.
func TestMain(m *testing.M) {
	labmachine.Hold()
	os.Exit(m.Run())
}

// machineOfRoot returns a tree that stands for the machine, with the programs
// of the real one and an /etc of its own. The test is skipped anywhere but in
// a throwaway virtual machine.
func machineOfRoot(t *testing.T) *labmachine.Machine {
	t.Helper()
	if err := labmodule.Throwaway(); err != nil {
		t.Skip(err)
	}
	m, err := labmachine.New(directoryOfRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := m.System(); err != nil {
		t.Fatal(err)
	}
	return m
}

// inside runs a script as root with the tree as its root directory, and
// returns its pid and what it printed. With connected set, the standard input
// and output of its shell are a TCP connection, and what it printed is what
// came through it.
func inside(t *testing.T, m *labmachine.Machine, script string, connected bool) (pid int, printed string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), answer)
	defer cancel()
	cmd := m.Command("/bin/sh", script)
	cmd.Env = []string{"PATH=" + benignPath, "LANG=C", "HOME=/root"}
	if !connected {
		done := make(chan struct{})
		var out []byte
		var err error
		go func() { out, err = cmd.CombinedOutput(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-done
		}
		if cmd.Process == nil {
			t.Fatalf("start %s: %v", script, err)
		}
		return cmd.Process.Pid, strings.TrimSpace(string(out))
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	far, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	near, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	end, err := near.(*net.TCPConn).File()
	_ = near.Close()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdin, cmd.Stdout = end, end
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", script, err)
	}
	_ = end.Close()
	_ = cmd.Wait()
	deadline, _ := ctx.Deadline()
	_ = far.SetReadDeadline(deadline)
	out, err := io.ReadAll(far)
	if err != nil && !errors.Is(err, io.EOF) && len(out) == 0 {
		t.Fatalf("read what %s printed: %v", script, err)
	}
	return cmd.Process.Pid, strings.TrimSpace(string(out))
}

// changed returns how many changes to the directories of the accounts the
// kernel side has reported so far.
func (l *lab) changed() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.changes)
}

// sawSince puts the changes that were reported since a count into a line:
// the program, the file and how, for whoever reads the log of a run.
func (l *lab) sawSince(count int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var words []string
	for _, c := range l.changes[count:] {
		word := fmt.Sprintf("%s %s %s", c.Comm, c.How, c.Path())
		for _, flag := range []struct {
			set  bool
			name string
		}{{c.Created, "created"}, {c.WriteOnly, "write-only"}, {c.Mapped, "mapped"}} {
			if flag.set {
				word += " " + flag.name
			}
		}
		if c.Other != "" {
			word += " other=" + c.Other
		}
		words = append(words, word)
	}
	if len(words) == 0 {
		return "nothing"
	}
	return strings.Join(words, "; ")
}

func TestAccounts(t *testing.T) {
	requireKernel(t)
	list, err := Edits()
	if err != nil {
		t.Fatal(err)
	}
	m := machineOfRoot(t)
	// The scripts are read from inside the tree.
	scripts := filepath.Join(m.Root, "lab")
	if err := os.Mkdir(scripts, 0o755); err != nil { //nolint:gosec // scripts that everybody may read
		t.Fatal(err)
	}
	for i := range list {
		if err := os.WriteFile(filepath.Join(scripts, list[i].Name+".sh"), list[i].Script, 0o755); err != nil { //nolint:gosec // as above
			t.Fatal(err)
		}
	}
	l := openAt(t, detect.Options{}, nil, m.PID())

	var report strings.Builder
	report.WriteString("| Edit | Expected | Measured |\n| --- | --- | --- |\n")
	for i := range list {
		edit := &list[i]
		t.Run(edit.Name, func(t *testing.T) {
			for _, tool := range edit.Needs {
				if _, ok := find(tool); !ok {
					t.Skipf("%s is not installed", tool)
				}
			}
			// Every edit starts from the same files.
			if err := m.Reset(); err != nil {
				t.Fatal(err)
			}
			l.settle(t)
			mark, seen := l.mark(), l.changed()
			pid, printed := inside(t, m, "/lab/"+edit.Name+".sh", edit.From == FromConnection)
			l.settle(t)
			if printed != "changed" {
				t.Fatalf("the edit did not work: it printed %q", printed)
			}

			measured, why := "none", ""
			var first *detect.Alert
			for _, a := range l.since(mark) {
				if !descends(&a, pid) {
					continue
				}
				switch {
				case a.Rule == detect.AccountChange && measured == "none":
					measured, why = "alert, "+a.Severity.String(), strings.Join(a.Reasons, "; ")
					if first != nil && (a.Incident != first.Incident || a.Change != detect.Escalated) {
						t.Errorf("the alert is %s in incident %d, want it to join incident %d", a.Change, a.Incident, first.Incident)
					}
				case edit.From == FromConnection && a.Rule == detect.DirectShell && first == nil && measured == "none":
					// The shell on the connection is told first, and the
					// change joins its incident.
					first = &a
				default:
					t.Errorf("an alert that the edit does not declare, by %s: %s", a.Rule, strings.Join(a.Reasons, "; "))
				}
			}
			want := edit.Expected()
			if edit.From == FromConnection {
				// The alert has the severity of its incident, which is that
				// of the shell.
				if first == nil {
					t.Errorf("no alert about the shell on the connection")
				} else {
					want = "alert, " + first.Severity.String()
				}
				if !strings.Contains(why, "a connection to another machine") {
					t.Errorf("the reasons do not say that it came through a connection: %s", why)
				}
			}
			if measured != want {
				t.Errorf("measured %s, want %s", measured, want)
			}
			t.Logf("%s: %s", measured, why)
			t.Logf("the kernel side reported: %s", l.sawSince(seen))
			fmt.Fprintf(&report, "| `%s` | %s | %s |\n", edit.Name, edit.Expected(), measured)
		})
	}
	t.Log("\n" + report.String())
}
