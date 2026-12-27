//go:build linux && (amd64 || arm64)

/*
 * @file relay_kernel_test.go
 * @brief End-to-end tests of the second detection: a shell is started on pipes or on a pseudo-terminal, the
 *        other ends are held by a process that does or does not hold a connection, and the alert is checked.
 *        The shell is the one of the machine and the connection goes to the test itself.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// selfConnected opens a connection from this process to itself and returns the
// port it goes to. While the test runs, this process holds a network socket
// with a remote end.
func selfConnected(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return ln.Addr().(*net.TCPAddr).AddrPort().Port()
}

// pipe returns the two ends of a pipe, closed when the test ends.
func pipe(t *testing.T) (rd, wr *os.File) {
	t.Helper()
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = rd.Close()
		_ = wr.Close()
	})
	return rd, wr
}

// shell starts the shell of the machine with nothing on its command line, so
// that it reads commands from in, and returns its pid. Its output and its
// errors go to out. The shell is killed when the test ends.
func shell(t *testing.T, in, out *os.File) int {
	t.Helper()
	cmd := exec.Command(program(t, "sh"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the shell: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

// untilAlert reads events until there is an alert about a process.
func (w *watcher) untilAlert(pid int) detect.Alert {
	w.t.Helper()
	w.until("alert about the shell", func(domain.Event) bool { return len(w.about(pid)) > 0 })
	return w.about(pid)[0]
}

// untilLookedAt reads events until the engine has asked what a process holds
// and got the answer, which is the last thing it asks before it judges.
func (w *watcher) untilLookedAt(pid int) {
	w.t.Helper()
	w.until("answer about what the process holds", func(ev domain.Event) bool {
		return ev.Kind == domain.KindHoldings &&
			slices.ContainsFunc(ev.Holdings.Procs, func(p domain.ProcKey) bool { return p.PID == pidOf(pid) })
	})
}

// checkRelayed fails the test unless an alert is the second detection at its
// highest, with this process as the one relay of both sides, holding a
// connection to the given port.
func checkRelayed(t *testing.T, a detect.Alert, port uint16) {
	t.Helper()
	if a.Rule != detect.RelayedShell || a.Severity != detect.SeverityHigh || a.Trigger != domain.KindHoldings {
		t.Fatalf("alert = rule %s, severity %s, on %s; want %s, high, on an answer\nreasons: %q", a.Rule, a.Severity, a.Trigger, detect.RelayedShell, a.Reasons)
	}
	if len(a.Relays) != 1 {
		t.Fatalf("relays = %+v, want one", a.Relays)
	}
	r := a.Relays[0]
	if r.Key.PID != pidOf(os.Getpid()) || !r.Input || !r.Output {
		t.Errorf("relay = %+v, want this process, for input and output", r)
	}
	if !r.Socket.Connected() || (r.Socket.Remote.Port() != port && r.Socket.Local.Port() != port) {
		t.Errorf("relay holds %+v, want a connection with port %d", r.Socket, port)
	}
	if !a.Peer.IsValid() {
		t.Errorf("the alert names no remote end")
	}
}

func TestShellOnPipesHeldByAProcessWithAConnectionRaisesAnAlert(t *testing.T) {
	requireKernel(t)
	w := watch(t)
	port := selfConnected(t)

	inR, _ := pipe(t)
	_, outW := pipe(t)
	pid := shell(t, inR, outW)

	a := w.untilAlert(pid)
	checkRelayed(t, a, port)
	if r := a.Relays[0]; !r.InputVia.IsZero() || !r.OutputVia.IsZero() {
		t.Errorf("relay = %+v, want one that holds the other ends itself", r)
	}
	if !strings.Contains(strings.Join(a.Reasons, "\n"), "a pipe") {
		t.Errorf("reasons = %q, want them to say the shell is on pipes", a.Reasons)
	}
	if a.Process.Key.PID != pidOf(pid) || a.Process.Comm != "sh" {
		t.Errorf("subject = %+v, want the shell", a.Process)
	}
}

func TestShellOnPipesHeldByAProcessWithoutAConnectionRaisesNothing(t *testing.T) {
	requireKernel(t)
	w := watch(t)

	inR, _ := pipe(t)
	_, outW := pipe(t)
	pid := shell(t, inR, outW)

	w.untilLookedAt(os.Getpid())
	if alerts := concerning(w, pid); len(alerts) != 0 {
		t.Errorf("alerts = %+v, want none: nobody at the other end holds a connection", alerts)
	}
	if w.engine.Watched() == 0 {
		t.Errorf("the shell is not being watched")
	}
}

func TestShellOnAPseudoTerminalWhoseMasterHoldsAConnectionRaisesAnAlert(t *testing.T) {
	requireKernel(t)
	w := watch(t)
	port := selfConnected(t)

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the master side: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock the terminal side: %v", err)
	}
	n, err := unix.IoctlGetUint32(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("number of the terminal: %v", err)
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.FormatUint(uint64(n), 10), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the terminal side: %v", err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	pid := shell(t, slave, slave)

	a := w.untilAlert(pid)
	checkRelayed(t, a, port)
	if !strings.Contains(strings.Join(a.Reasons, "\n"), "a pseudo-terminal") {
		t.Errorf("reasons = %q, want them to say the shell is on a pseudo-terminal", a.Reasons)
	}
}

func TestShellFedThroughAProgramThatOnlyPassesDataOnRaisesAnAlert(t *testing.T) {
	requireKernel(t)
	w := watch(t)
	port := selfConnected(t)

	// The shape of mkfifo with nc: the shell reads a pipe that cat fills
	// from a FIFO, and the process with the connection writes the FIFO and
	// reads what the shell answers.
	fifo := filepath.Join(t.TempDir(), "f")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	inR, inW := pipe(t)
	cat := exec.Command(program(t, "cat"), fifo)
	cat.Stdout = inW
	if err := cat.Start(); err != nil {
		t.Fatalf("start cat: %v", err)
	}
	t.Cleanup(func() {
		_ = cat.Process.Kill()
		_ = cat.Wait()
	})
	// Opening for writing returns once cat has the FIFO open for reading.
	feed, err := os.OpenFile(fifo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open the FIFO: %v", err)
	}
	t.Cleanup(func() { _ = feed.Close() })
	// Only cat may hold the writing end of the pipe the shell reads.
	if err := inW.Close(); err != nil {
		t.Fatal(err)
	}
	_, outW := pipe(t)
	pid := shell(t, inR, outW)

	a := w.untilAlert(pid)
	checkRelayed(t, a, port)
	if r := a.Relays[0]; r.InputVia.PID != pidOf(cat.Process.Pid) || !r.OutputVia.IsZero() {
		t.Errorf("relay = %+v, want one that feeds the shell through cat, pid %d, and reads its output itself", r, cat.Process.Pid)
	}
}

func TestShellThatOnlyReadsFromAProcessWithAConnectionRaisesNothing(t *testing.T) {
	requireKernel(t)
	w := watch(t)
	selfConnected(t)

	// The shape of a download piped into a shell: what the shell reads comes
	// from a process with a connection, and what it writes goes to a
	// program that keeps it.
	outR, outW := pipe(t)
	sink := exec.Command(program(t, "cat"))
	sink.Stdin = outR
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = null.Close() })
	sink.Stdout, sink.Stderr = null, null
	if err := sink.Start(); err != nil {
		t.Fatalf("start cat: %v", err)
	}
	t.Cleanup(func() {
		_ = sink.Process.Kill()
		_ = sink.Wait()
	})
	// Only cat may hold the reading end of the pipe the shell writes.
	if err := outR.Close(); err != nil {
		t.Fatal(err)
	}
	inR, _ := pipe(t)
	pid := shell(t, inR, outW)

	w.untilLookedAt(sink.Process.Pid)
	w.untilLookedAt(os.Getpid())
	if alerts := concerning(w, pid); len(alerts) != 0 {
		t.Errorf("alerts = %+v, want none: only what the shell reads leads to a connection", alerts)
	}
}

func TestShellAlreadyRelayedWhenTheSensorStartsIsFound(t *testing.T) {
	requireKernel(t)
	port := selfConnected(t)

	// Started before the sensor: nothing saw the shell run its program, so
	// what it was started with is read from the machine.
	inR, _ := pipe(t)
	_, outW := pipe(t)
	pid := shell(t, inR, outW)

	w := watchAlone(t)
	w.until("snapshot of the shell", func(ev domain.Event) bool {
		return ev.Kind == domain.KindSnapshot && ev.Snapshot.Key.PID == pidOf(pid)
	})
	a := w.untilAlert(pid)
	checkRelayed(t, a, port)
	if len(a.Args) == 0 || filepath.Base(a.Args[0]) != "sh" {
		t.Errorf("arguments = %q, want those the shell was started with", a.Args)
	}
}
