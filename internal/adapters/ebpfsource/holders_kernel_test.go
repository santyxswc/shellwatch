//go:build linux && (amd64 || arm64)

/*
 * @file holders_kernel_test.go
 * @brief Tests of the file iterator against the running kernel: a pipe, a pseudo-terminal and a pair of
 *        sockets are made with ordinary system calls, and the iterator is asked who holds each end.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// sleeper starts a program that does nothing, with f as its standard input,
// and returns its pid and what the kernel says its standard input is.
func sleeper(t *testing.T, r *recorder, f *os.File) (int, domain.Descriptor) {
	t.Helper()
	cmd := exec.Command(program(t, "sleep"), "60")
	cmd.Stdin = f
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid, r.exec(cmd.Process.Pid).Stdio[0]
}

// ask puts a question to the kernel and returns the answer.
func ask(t *testing.T, r *recorder, q domain.Question) *domain.Holdings {
	t.Helper()
	r.src.Ask(q)
	ev := r.wait("answer", func(ev domain.Event) bool {
		return ev.Kind == domain.KindHoldings && slices.Equal(ev.Holdings.Files, q.Files) &&
			slices.Equal(ev.Holdings.Procs, q.Procs) && ev.BootNs >= q.NotBefore
	})
	// The answer is taken out of what was seen, so the next question with the
	// same words gets its own.
	r.seen = slices.DeleteFunc(r.seen, func(seen domain.Event) bool { return seen.Holdings == ev.Holdings })
	return ev.Holdings
}

// held returns the open file a process knows by a number, and whether the
// answer has it.
func held(h *domain.Holdings, pid int, f *os.File) (domain.Holding, bool) {
	fd := uint32(f.Fd()) //nolint:gosec // a descriptor is a small number
	return heldAt(h, pid, fd)
}

// heldAt is held for a descriptor given by its number.
func heldAt(h *domain.Holdings, pid int, fd uint32) (domain.Holding, bool) {
	for _, one := range h.Held {
		if one.Proc.PID == pidOf(pid) && one.FD == fd {
			return one, true
		}
	}
	return domain.Holding{}, false
}

func TestBothEndsOfAPipeAreFound(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = rd.Close()
		_ = wr.Close()
	})
	pid, stdin := sleeper(t, r, rd)
	if stdin.Type() != domain.FilePipe {
		t.Fatalf("standard input of the program is %+v, want a pipe", stdin)
	}
	answer := ask(t, r, domain.Question{Files: []domain.FileID{stdin.File}})

	reader, ok := heldAt(answer, pid, 0)
	if !ok || reader.File != stdin.File || !reader.Reads() || reader.Writes() {
		t.Errorf("standard input of the program = %+v (found: %t), want the reading end of the pipe", reader, ok)
	}
	writer, ok := held(answer, os.Getpid(), wr)
	if !ok || writer.File != stdin.File || !writer.Writes() || writer.Reads() {
		t.Errorf("the other end, held by the test = %+v (found: %t), want the writing end of the same pipe", writer, ok)
	}
	if !reader.Peer.IsZero() || !writer.Peer.IsZero() {
		t.Errorf("a pipe was given another end: %+v and %+v", reader.Peer, writer.Peer)
	}
	for _, one := range answer.Held {
		if one.File != stdin.File {
			t.Errorf("the answer holds a file nobody asked about: %+v", one)
		}
	}
}

func TestMasterOfAPseudoTerminalIsFoundFromItsTerminalSide(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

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

	pid, stdin := sleeper(t, r, slave)
	if stdin.Type() != domain.FileChar {
		t.Fatalf("standard input of the program is %+v, want a terminal", stdin)
	}
	answer := ask(t, r, domain.Question{Files: []domain.FileID{stdin.File}})

	side, ok := heldAt(answer, pid, 0)
	if !ok || side.File != stdin.File || !side.Peer.IsZero() {
		t.Errorf("standard input of the program = %+v (found: %t), want the terminal side and no other end", side, ok)
	}
	other, ok := held(answer, os.Getpid(), master)
	if !ok || other.Peer != stdin.File || other.File == stdin.File {
		t.Errorf("the master side, held by the test = %+v (found: %t), want a file whose other end is %+v", other, ok, stdin.File)
	}
}

func TestOtherEndOfAUnixSocketIsFound(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	near, far := os.NewFile(uintptr(pair[0]), "near"), os.NewFile(uintptr(pair[1]), "far")
	t.Cleanup(func() {
		_ = near.Close()
		_ = far.Close()
	})
	pid, stdin := sleeper(t, r, near)
	if stdin.Type() != domain.FileSocket || stdin.Sock.Family != domain.AFUnix {
		t.Fatalf("standard input of the program is %+v, want a UNIX socket", stdin)
	}
	answer := ask(t, r, domain.Question{Files: []domain.FileID{stdin.File}})

	mine, ok := heldAt(answer, pid, 0)
	if !ok || mine.File != stdin.File || mine.Peer.IsZero() {
		t.Fatalf("standard input of the program = %+v (found: %t), want the socket and the identity of its other end", mine, ok)
	}
	other, ok := held(answer, os.Getpid(), far)
	if !ok || other.Peer != stdin.File || other.File != mine.Peer {
		t.Errorf("the other end, held by the test = %+v (found: %t), want %+v connected to %+v", other, ok, mine.Peer, stdin.File)
	}
}

func TestPipesAndNetworkSocketsOfAProcessAreListed(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = rd.Close()
		_ = wr.Close()
	})
	ln := listening(t)
	addr, err := unix.Getsockname(int(ln.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	lport := addr.(*unix.SockaddrInet4).Port
	conn, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(lport)))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	dialed, err := conn.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	plain, err := os.Open("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	pair := localPair(t)

	self := domain.ProcKey{PID: pidOf(os.Getpid())}
	answer := ask(t, r, domain.Question{Procs: []domain.ProcKey{self}})

	if one, ok := held(answer, os.Getpid(), wr); !ok || one.Type() != domain.FilePipe || !one.Writes() {
		t.Errorf("the writing end of a pipe = %+v (found: %t)", one, ok)
	}
	if one, ok := held(answer, os.Getpid(), ln); !ok || !one.Sock.Internet() || !one.Sock.Listening() {
		t.Errorf("the listening socket = %+v (found: %t)", one, ok)
	}
	one, ok := held(answer, os.Getpid(), dialed)
	if !ok || !one.Sock.Connected() || int(one.Sock.Remote.Port()) != lport || one.Sock.Listening() {
		t.Errorf("the connected socket = %+v (found: %t), want one connected to port %d", one, ok, lport)
	}
	if one, ok := held(answer, os.Getpid(), plain); ok {
		t.Errorf("a regular file was listed: %+v", one)
	}
	if one, ok := held(answer, os.Getpid(), pair); ok {
		t.Errorf("a socket of the machine itself was listed: %+v", one)
	}
	start := answer.Held[0].Proc.StartNs
	for _, one := range answer.Held {
		if one.Proc.PID != self.PID || one.Proc.StartNs != start || start == 0 {
			t.Errorf("a file of another process, or one without a start time, was listed: %+v", one)
		}
		if one.Type() != domain.FilePipe && !one.Sock.Internet() {
			t.Errorf("something that is neither a pipe nor a network socket was listed: %+v", one)
		}
	}
}

func TestQuestionAboutNothingIsAnsweredAtItsTime(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	now, err := bootNow()
	if err != nil {
		t.Fatal(err)
	}
	later := now + uint64(300*time.Millisecond)
	r.src.Ask(domain.Question{NotBefore: later})
	// A question asked afterwards for right now does not wait behind it.
	first := r.wait("an answer", func(ev domain.Event) bool { return ev.Kind == domain.KindHoldings })
	if first.BootNs < later {
		t.Fatalf("the answer came at %d, before the time the question named, %d", first.BootNs, later)
	}
	if h := first.Holdings; len(h.Held) != 0 || len(h.Files) != 0 || len(h.Procs) != 0 || h.Truncated {
		t.Errorf("a question about nothing was answered with %+v", h)
	}
	if late := time.Duration(first.BootNs - later); late > 2*time.Second { //nolint:gosec // checked above
		t.Errorf("the answer came %v after its time", late)
	}
}

func TestQuestionForNowIsAnsweredBeforeOneForLater(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	now, err := bootNow()
	if err != nil {
		t.Fatal(err)
	}
	nobody := domain.FileID{Dev: 1, Ino: 1}
	r.src.Ask(domain.Question{NotBefore: now + uint64(400*time.Millisecond)})
	r.src.Ask(domain.Question{Files: []domain.FileID{nobody}})

	first := r.wait("an answer", func(ev domain.Event) bool { return ev.Kind == domain.KindHoldings })
	if len(first.Holdings.Files) != 1 || len(first.Holdings.Held) != 0 {
		t.Errorf("the first answer = %+v, want the one about a file nobody holds", first.Holdings)
	}
}

func TestQuestionsThatDoNotFitAreCounted(t *testing.T) {
	var s Source
	for range maxPending + 3 {
		s.Ask(domain.Question{NotBefore: 1 << 62})
	}
	if len(s.pending) != maxPending || s.Unasked() != 3 {
		t.Errorf("%d question(s) waiting and %d dropped, want %d and 3", len(s.pending), s.Unasked(), maxPending)
	}
}

func TestWaitOnTheRingEndsWhenAQuestionIsDue(t *testing.T) {
	var s Source
	if got := s.untilDue(time.Second); got != time.Second {
		t.Errorf("with no question the wait is %v, want the limit", got)
	}
	now, err := bootNow()
	if err != nil {
		t.Fatal(err)
	}
	s.Ask(domain.Question{NotBefore: now + uint64(time.Hour)})
	if got := s.untilDue(time.Second); got != time.Second {
		t.Errorf("with a question for much later the wait is %v, want the limit", got)
	}
	s.Ask(domain.Question{NotBefore: now + uint64(100*time.Millisecond)})
	if got := s.untilDue(time.Second); got <= 0 || got > 100*time.Millisecond {
		t.Errorf("with a question due in 100ms the wait is %v", got)
	}
	s.Ask(domain.Question{})
	if got := s.untilDue(time.Second); got != 0 {
		t.Errorf("with a question for now the wait is %v, want none", got)
	}
}
