//go:build linux && (amd64 || arm64)

/*
 * @file privileges_kernel_test.go
 * @brief Tests against the running kernel of a source that gives up its privileges: what the process keeps,
 *        what it can still do and what it cannot do any more.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// What the parent tells the copy of the test binary that gives up privileges.
// See TestMain.
const (
	giveUpEnv = "SHELLWATCH_TEST_GIVE_UP" // the capabilities it starts with
	setUIDEnv = "SHELLWATCH_TEST_SETUID"  // a set-user-ID copy of id, of root
)

// With what capabilities the copy starts.
const (
	withPtrace    = "with-ptrace"
	withoutPtrace = "without-ptrace"
	// withBlock is withPtrace for a source that refuses executions.
	withBlock = "with-block"
)

// serviceUID is the user the copy runs as.
const serviceUID = 65534

// exitCGO is how the copy ends when its binary cannot give up privileges.
const exitCGO = 3

// givenUp is the line the copy prints when its privileges are gone.
const givenUp = "given up"

// bpfSysctl is the setting that keeps bpf(2) from users with no capability.
const bpfSysctl = "/proc/sys/kernel/unprivileged_bpf_disabled"

// useWithoutPrivileges opens a source, gives up the privileges and checks what
// is left, all in the calling process, which it ends. No test can do this in
// the process that runs the others: it is for good.
func useWithoutPrivileges(mode string) {
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, mode+": "+format+"\n", args...)
		os.Exit(1)
	}
	// More threads than the runtime would have by itself: all of them must lose
	// the capabilities.
	for range 8 {
		go func() {
			runtime.LockOSThread()
			select {}
		}()
	}

	opts, programs := Options{}, 45
	if mode == withBlock {
		// Four more programs: the ones that refuse, and the ones that note
		// down whom to refuse.
		opts, programs = refusing(), 49
	}
	src, err := Open(opts)
	if err != nil {
		fail("Open: %v", err)
	}
	if err := src.GiveUpPrivileges(); errors.Is(err, errors.ErrUnsupported) {
		fmt.Fprintf(os.Stderr, "the test binary is built with cgo and cannot give up its privileges; "+
			"run the tests with CGO_ENABLED=0: %v\n", err)
		os.Exit(exitCGO)
	} else if err != nil {
		fail("GiveUpPrivileges: %v", err)
	}
	// The parent closes bpf(2) to users with no capability before the rest.
	fmt.Println(givenUp)
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		fail("wait for the parent: %v", err)
	}

	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		fail("uname: %v", err)
	}
	var want uint64
	for _, c := range neededAfterStart(unix.ByteSliceToString(name.Release[:])) {
		want |= 1 << c
	}
	threads, err := threadStatuses()
	if err != nil || len(threads) < 8 {
		fail("%d threads read, %v", len(threads), err)
	}
	for tid, status := range threads {
		if status["CapPrm"] != fmt.Sprintf("%016x", want) || status["CapEff"] != status["CapPrm"] ||
			status["NoNewPrivs"] != "1" {
			fail("thread %s has CapPrm %s, CapEff %s and NoNewPrivs %s; want %016x and 1",
				tid, status["CapPrm"], status["CapEff"], status["NoNewPrivs"], want)
		}
	}

	if err := stillSees(src, mode != withoutPtrace); err != nil {
		fail("%v", err)
	}
	if mode == withBlock {
		if err := stillRefuses(src); err != nil {
			fail("%v", err)
		}
	}
	if m, err := src.Metrics(); err != nil || len(m.Programs) != programs {
		fail("the metrics have %d programs, err = %v, want %d", len(m.Programs), err, programs)
	}
	if _, err := src.Lost(); err != nil {
		fail("Lost: %v", err)
	}

	if second, err := Open(Options{}); err == nil {
		_ = second.Close()
		fail("a second source was opened")
	} else if !errors.Is(err, ErrPrivileges) {
		fail("the second Open failed for another reason than privileges: %v", err)
	}

	out, err := exec.Command(os.Getenv(setUIDEnv), "-u").Output() //nolint:gosec // the path the parent gave
	if got := strings.TrimSpace(string(out)); err != nil || got != strconv.Itoa(serviceUID) {
		fail("a set-user-ID program of root runs as user %q (%v), want %d", got, err, serviceUID)
	}

	if err := src.Close(); err != nil {
		fail("Close: %v", err)
	}
	os.Exit(0)
}

// threadStatuses returns the fields of the status of every thread of this
// process, by thread id.
func threadStatuses() (map[string]map[string]string, error) {
	files, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil {
		return nil, err
	}
	threads := make(map[string]map[string]string, len(files))
	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // a path under /proc
		if err != nil {
			return nil, err
		}
		fields := make(map[string]string)
		for line := range strings.Lines(string(data)) {
			if name, value, ok := strings.Cut(line, ":"); ok {
				fields[name] = strings.TrimSpace(value)
			}
		}
		threads[filepath.Base(filepath.Dir(file))] = fields
	}
	return threads, nil
}

// stillSees checks that the source reports an execution and answers who holds
// the pipe that the program reads. ptrace says whether it could read the path
// of the programs that ran before it, as its parent.
func stillSees(src *Source, ptrace bool) error {
	rd, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer wr.Close() //nolint:errcheck // a pipe of the test
	defer rd.Close() //nolint:errcheck // a pipe of the test
	sleeper := exec.Command("sleep", "60")
	sleeper.Stdin = rd
	if err := sleeper.Start(); err != nil {
		return fmt.Errorf("start a program: %w", err)
	}
	defer func() {
		_ = sleeper.Process.Kill()
		_ = sleeper.Wait()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var pipe domain.FileID
	parentPath, parentSeen := "", false
	for {
		ev, err := src.Next(ctx)
		if err != nil {
			return fmt.Errorf("no execution and answer (execution seen: %t): %w", !pipe.IsZero(), err)
		}
		switch {
		case ev.Kind == domain.KindSnapshot && ev.Snapshot.Key.PID == pidOf(os.Getppid()):
			parentPath, parentSeen = ev.Snapshot.ExePath, true
		case ev.Kind == domain.KindExec && ev.Exec.Key.PID == pidOf(sleeper.Process.Pid):
			if !parentSeen || (parentPath != "") != ptrace {
				return fmt.Errorf("the parent was seen: %t, with path %q; with SYS_PTRACE: %t", parentSeen, parentPath, ptrace)
			}
			pipe = ev.Exec.Stdio[0].File
			src.Ask(domain.Question{Files: []domain.FileID{pipe}})
		case ev.Kind == domain.KindHoldings && slices.Contains(ev.Holdings.Files, pipe):
			reader, read := heldAt(ev.Holdings, sleeper.Process.Pid, 0)
			writer, written := held(ev.Holdings, os.Getpid(), wr)
			if !read || !written || reader.File != pipe || writer.File != pipe {
				return fmt.Errorf("the answer lacks an end of the pipe: %+v", ev.Holdings.Held)
			}
			return nil
		}
	}
}

// closeBPF keeps bpf(2) from users with no capability, as most distributions
// do. It cannot be undone until the machine starts again, so it is done in a
// machine of the tests only, and not on the shared one that also runs the
// tests with containers.
func closeBPF(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(bpfSysctl)
	if err != nil {
		t.Logf("%s cannot be read: %v", bpfSysctl, err)
		return
	}
	switch value := strings.TrimSpace(string(data)); {
	case value != "0":
		t.Logf("%s is already %s", bpfSysctl, value)
	case os.Getenv(dockerTestsEnv) != "" || os.Getenv(kernelTestsEnv) == "":
		t.Logf("%s is 0 and is left so: this is not a machine of the tests only", bpfSysctl)
	default:
		if err := os.WriteFile(bpfSysctl, []byte("1"), 0o600); err != nil {
			t.Fatalf("set %s: %v", bpfSysctl, err)
		}
	}
}

func TestASourceGoesOnWithoutItsPrivileges(t *testing.T) {
	requireKernel(t)
	setUID := publicCopy(t, "id")
	if err := os.Chmod(setUID, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	// The program does give root to who has not given that up.
	control := exec.Command(setUID, "-u")
	control.Dir = "/"
	control.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: serviceUID, Gid: serviceUID}}
	if out, err := control.Output(); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Fatalf("the set-user-ID program runs as %q (%v), want root", out, err)
	}

	tests := []struct {
		mode string
		caps []uintptr
	}{
		{mode: withPtrace, caps: []uintptr{unix.CAP_BPF, unix.CAP_PERFMON, unix.CAP_SYS_PTRACE}},
		{mode: withoutPtrace, caps: []uintptr{unix.CAP_BPF, unix.CAP_PERFMON}},
		{mode: withBlock, caps: []uintptr{unix.CAP_BPF, unix.CAP_PERFMON, unix.CAP_SYS_PTRACE}},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			if tt.mode == withBlock {
				requireBlock(t)
			}
			var stderr strings.Builder
			cmd := exec.Command(launcher(t))
			cmd.Dir = "/"
			cmd.Env = append(os.Environ(), giveUpEnv+"="+tt.mode, setUIDEnv+"="+setUID)
			cmd.Stderr = &stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential:  &syscall.Credential{Uid: serviceUID, Gid: serviceUID},
				AmbientCaps: tt.caps,
			}
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatalf("start the copy: %v", err)
			}
			line, _ := bufio.NewReader(stdout).ReadString('\n')
			if strings.TrimSpace(line) == givenUp {
				closeBPF(t)
				_, _ = io.WriteString(stdin, "\n")
			}
			_ = stdin.Close()
			err = cmd.Wait()

			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() == exitCGO && os.Getenv(kernelTestsEnv) == "" {
				t.Skip(stderr.String())
			}
			if err != nil || strings.TrimSpace(line) != givenUp {
				t.Fatalf("the copy: %v\n%s", err, stderr.String())
			}
		})
	}
}
