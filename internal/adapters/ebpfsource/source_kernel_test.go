//go:build linux && amd64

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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// kernelTestsEnv makes a missing privilege a failure instead of a skip. The VM
// and CI targets set it so a misconfigured job cannot pass by skipping.
const kernelTestsEnv = "SHELLWATCH_KERNEL_TESTS"

// requireKernel skips the test unless it can load programs into the kernel.
func requireKernel(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	if os.Getenv(kernelTestsEnv) != "" {
		t.Fatalf("%s is set but the test is not running as root", kernelTestsEnv)
	}
	t.Skip("needs root on a kernel with BTF; run `make test-vm`")
}

// openSource loads the programs and detaches them when the test ends.
func openSource(t *testing.T) *Source {
	t.Helper()
	src, err := Open(Options{})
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

// waitForExec reads events until the exec of pid shows up.
func waitForExec(t *testing.T, src *Source, pid int) domain.Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		ev, err := src.Next(ctx)
		if err != nil {
			t.Fatalf("no exec event for pid %d: %v", pid, err)
		}
		if ev.Kind == domain.KindExec && ev.Exec.Proc.PID == uint32(pid) { //nolint:gosec // pids are positive
			return ev
		}
	}
}

// startTicks returns the start time of a process as /proc reports it: clock
// ticks since boot, derived by the kernel from the same field the programs read.
func startTicks(t *testing.T, pid int) uint64 {
	t.Helper()
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("read stat: %v", err)
	}
	// The command name is in parentheses and may contain spaces; the numeric
	// fields start after the last closing parenthesis. starttime is field 22.
	rest := string(stat[strings.LastIndexByte(string(stat), ')')+2:])
	fields := strings.Fields(rest)
	const starttime = 22 - 3
	if len(fields) <= starttime {
		t.Fatalf("unexpected stat format: %q", stat)
	}
	ticks, err := strconv.ParseUint(fields[starttime], 10, 64)
	if err != nil {
		t.Fatalf("parse starttime: %v", err)
	}
	return ticks
}

// nsPerTick is the length of a /proc clock tick; USER_HZ is 100 on every Linux
// architecture.
const nsPerTick = uint64(time.Second / 100)

func TestExecIsReported(t *testing.T) {
	requireKernel(t)
	src := openSource(t)

	path, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("find a program to run: %v", err)
	}
	before := time.Now()
	cmd := exec.Command(path)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", path, err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("run %s: %v", path, err)
	}

	ev := waitForExec(t, src, pid)
	got := ev.Exec

	if got.Filename != path {
		t.Errorf("Filename = %q, want %q", got.Filename, path)
	}
	if got.FilenameTruncated {
		t.Errorf("FilenameTruncated is set for a short path")
	}
	if got.Comm != "true" {
		t.Errorf("Comm = %q, want %q", got.Comm, "true")
	}
	if want := uint32(os.Getuid()); got.UID != want || got.EUID != want { //nolint:gosec // uids are non-negative
		t.Errorf("UID, EUID = %d, %d; want %d for both", got.UID, got.EUID, want)
	}
	if got.Proc.StartNs == 0 {
		t.Errorf("Proc.StartNs is zero")
	}

	// The parent is this test process; its identity can be checked against
	// what /proc says about it.
	self := os.Getpid()
	if got.Parent.PID != uint32(self) { //nolint:gosec // pids are positive
		t.Errorf("Parent.PID = %d, want %d", got.Parent.PID, self)
	}
	if gotTicks, want := got.Parent.StartNs/nsPerTick, startTicks(t, self); gotTicks != want {
		t.Errorf("Parent.StartNs = %d (%d ticks), /proc says %d ticks", got.Parent.StartNs, gotTicks, want)
	}
	if got.Proc.StartNs <= got.Parent.StartNs {
		t.Errorf("child started at %d, not after its parent at %d", got.Proc.StartNs, got.Parent.StartNs)
	}

	// The wall-clock conversion must land the event inside the test.
	const slack = 2 * time.Second
	if ev.Time.Before(before.Add(-slack)) || ev.Time.After(time.Now().Add(slack)) {
		t.Errorf("Time = %v, outside the test window starting at %v", ev.Time, before)
	}

	lost, err := src.Lost()
	if err != nil {
		t.Fatalf("Lost: %v", err)
	}
	if len(lost) != 0 {
		t.Errorf("Lost = %v, want nothing lost on an idle machine", lost)
	}
	if n := src.Undecodable(); n != 0 {
		t.Errorf("Undecodable = %d, want 0", n)
	}
}

func TestLongFilenameIsFlaggedAsTruncated(t *testing.T) {
	requireKernel(t)
	src := openSource(t)

	target, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("find a program to run: %v", err)
	}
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
	if err := os.Symlink(target, long); err != nil {
		t.Fatalf("link the program: %v", err)
	}

	cmd := exec.Command(long)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("run: %v", err)
	}

	got := waitForExec(t, src, pid).Exec
	if !got.FilenameTruncated {
		t.Errorf("FilenameTruncated is not set for a %d byte path", len(long))
	}
	if !strings.HasPrefix(long, got.Filename) || got.Filename == "" {
		t.Errorf("Filename = %q is not a prefix of the path that ran", got.Filename)
	}
}
