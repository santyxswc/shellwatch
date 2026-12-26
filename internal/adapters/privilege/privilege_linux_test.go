/*
 * @file privilege_linux_test.go
 * @brief Tests of giving up privileges, and of becoming another user, in every thread of a copy of the test
 *        binary. The first needs no root. The second needs it, and is skipped without.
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
	"strconv"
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

// becomeEnv has a copy of the test binary become another user and then keep the
// capability whose number it holds, or none when it holds "none".
const becomeEnv = "SHELLWATCH_TEST_BECOME"

// otherUser is the user that the copy becomes.
const otherUser = 62871

func TestMain(m *testing.M) {
	if os.Getenv(keepEnv) != "" {
		keepNothing()
	}
	if kept := os.Getenv(becomeEnv); kept != "" {
		becomeAndKeep(kept)
	}
	os.Exit(m.Run())
}

// becomeAndKeep makes the process another user, gives up its capabilities but
// the one that is named, prints what every thread is then and ends it.
func becomeAndKeep(kept string) {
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
	var keep []int
	if kept != "none" {
		n, err := strconv.Atoi(kept)
		if err != nil {
			fail(1, err)
		}
		keep = []int{n}
	}
	if err := Become(otherUser); errors.Is(err, errors.ErrUnsupported) {
		fail(exitCGO, err)
	} else if err != nil {
		fail(1, err)
	}
	if err := Keep(keep...); errors.Is(err, errors.ErrUnsupported) {
		fail(exitCGO, err)
	} else if err != nil {
		fail(1, err)
	}
	// The files about itself are still its own: a process that changed its
	// user and was not told otherwise could not read them.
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
			case "Uid", "Gid", "Groups", "CapPrm", "CapEff", "NoNewPrivs":
				state = append(state, name+"="+strings.Join(strings.Fields(value), ","))
			}
		}
		fmt.Println("thread", strings.Join(state, " "))
	}
	os.Exit(0)
}

// TestBecomingAnotherUserChangesEveryThreadAndLeavesTheCapabilitiesToChooseFrom
// needs root with CAP_SETUID, CAP_SETGID and CAP_KILL, as in a container. It
// loads nothing into the kernel.
func TestBecomingAnotherUserChangesEveryThreadAndLeavesTheCapabilitiesToChooseFrom(t *testing.T) {
	have, err := Permitted()
	if err != nil {
		t.Fatal(err)
	}
	const needed = 1<<unix.CAP_SETUID | 1<<unix.CAP_SETGID | 1<<unix.CAP_KILL
	if os.Geteuid() != 0 || have&needed != needed {
		t.Skip("needs root with CAP_SETUID, CAP_SETGID and CAP_KILL")
	}
	const ids = "62871,62871,62871,62871"
	for _, tt := range []struct {
		name, kept, caps string
	}{
		{"nothing is kept", "none", "0000000000000000"},
		// As on a kernel that asks for a capability at every use of a map.
		{"one capability is kept", strconv.Itoa(unix.CAP_KILL), fmt.Sprintf("%016x", 1<<unix.CAP_KILL)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), becomeEnv+"="+tt.kept)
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
			want := "thread Uid=" + ids + " Gid=" + ids + " Groups= CapPrm=" + tt.caps + " CapEff=" + tt.caps + " NoNewPrivs=1"
			n := 0
			for line := range strings.Lines(string(out)) {
				n++
				if got := strings.TrimSpace(line); got != want {
					t.Errorf("%q, want %q", got, want)
				}
			}
			if n < threads {
				t.Errorf("%d threads, want at least %d", n, threads)
			}
		})
	}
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
