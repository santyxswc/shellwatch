/*
 * @file privilege_linux_test.go
 * @brief Test, with no root, of giving up privileges in every thread of a copy of the test binary.
 * @author Santiago Caicedo
 */

package privilege

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// keepEnv has a copy of the test binary give up its privileges: it is for good
// in the process that does it.
const keepEnv = "SHELLWATCH_TEST_KEEP"

// exitCGO is how the copy ends when its binary cannot give up privileges.
const exitCGO = 3

// threads is how many threads the copy has at least.
const threads = 8

func TestMain(m *testing.M) {
	if os.Getenv(keepEnv) != "" {
		keepNothing()
	}
	os.Exit(m.Run())
}

// keepNothing gives up every privilege of the process, prints what every
// thread has then and ends it.
func keepNothing() {
	fail := func(code int, err error) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(code)
	}
	ready := make(chan struct{})
	for range threads {
		go func() {
			runtime.LockOSThread()
			ready <- struct{}{}
			select {}
		}()
		<-ready
	}
	if err := Keep(); errors.Is(err, errors.ErrUnsupported) {
		fail(exitCGO, err)
	} else if err != nil {
		fail(1, err)
	}
	have, err := Permitted()
	if err != nil {
		fail(1, err)
	}
	fmt.Println("permitted", have)

	files, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil {
		fail(1, err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // a path under /proc
		if err != nil {
			fail(1, err)
		}
		var state []string
		for line := range strings.Lines(string(data)) {
			switch name, value, _ := strings.Cut(line, ":"); name {
			case "CapEff", "CapPrm", "NoNewPrivs":
				state = append(state, name+"="+strings.TrimSpace(value))
			}
		}
		fmt.Println("thread", strings.Join(state, " "))
	}
	os.Exit(0)
}

func TestKeepingNothingLeavesNoThreadAWayToPrivileges(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), keepEnv+"=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == exitCGO {
		t.Skipf("the test binary has cgo, as under -race, and cannot change all of its threads: %s", stderr.String())
	}
	if err != nil {
		t.Fatalf("the copy: %v\n%s", err, stderr.String())
	}

	first, rest, _ := strings.Cut(string(out), "\n")
	if first != "permitted 0" {
		t.Errorf("first line = %q, want no capability", first)
	}
	const want = "thread CapPrm=0000000000000000 CapEff=0000000000000000 NoNewPrivs=1"
	n := 0
	for line := range strings.Lines(rest) {
		n++
		if got := strings.TrimSpace(line); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if n < threads {
		t.Errorf("%d threads, want at least %d", n, threads)
	}
}

// The capabilities that are reported are those of the process.
func TestPermittedReadsWhatTheKernelSays(t *testing.T) {
	got, err := Permitted()
	if err != nil {
		t.Fatal(err)
	}
	var header = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		t.Fatal(err)
	}
	if want := uint64(data[1].Permitted)<<32 | uint64(data[0].Permitted); got != want {
		t.Errorf("Permitted() = %#x, want %#x", got, want)
	}
}
