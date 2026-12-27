//go:build linux && (amd64 || arm64)

/*
 * @file detect_kernel_test.go
 * @brief End-to-end tests of the first detection: what the kernel programs report goes through the process
 *        table and the detection engine, and the alert is checked. The state the detection looks for is made
 *        with ordinary system calls and harmless programs, so no attack tool runs.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// watcher runs the sensor as the command does: every event goes to the process
// table and then to the detection engine. It keeps the alerts.
type watcher struct {
	t      *testing.T
	src    *Source
	table  *proctable.Table
	engine *detect.Engine
	alerts []detect.Alert
	events int
	// refused are the executions that the kernel side did not let happen.
	refused []*domain.Refused
}

// watch gives the test the standing sensor, started over, and a process table
// and a detection engine of its own.
func watch(t *testing.T) *watcher {
	t.Helper()
	return watchWith(t, Options{}, nil)
}

// watchWith is watch with options for the source and with exceptions for the
// engine, which may be nil. With options the sensor is one of its own.
func watchWith(t *testing.T, opts Options, except *detect.Exceptions) *watcher {
	t.Helper()
	return watching(t, sensor(t, opts), except)
}

// watchAlone is watch with a sensor that only this test has; see alone.
func watchAlone(t *testing.T) *watcher {
	t.Helper()
	return watching(t, alone(t, Options{}), nil)
}

// watching puts a new process table and a new detection engine after a source.
func watching(t *testing.T, src *Source, except *detect.Exceptions) *watcher {
	t.Helper()
	table := proctable.New(proctable.Options{})
	return &watcher{t: t, src: src, table: table, engine: detect.New(table, detect.Options{Exceptions: except})}
}

// until reads events until one matches.
func (w *watcher) until(what string, match func(domain.Event) bool) {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		ev, err := w.src.Next(ctx)
		if err != nil {
			w.t.Fatalf("no %s among %d events: %v", what, w.events, err)
		}
		w.events++
		w.table.Apply(ev)
		w.alerts = append(w.alerts, w.engine.Apply(ev)...)
		if ev.Kind == domain.KindRefused {
			w.refused = append(w.refused, ev.Refused)
		}
		for _, q := range w.engine.Questions() {
			w.src.Ask(q)
		}
		if match(ev) {
			return
		}
	}
}

// untilExit reads events until the process with the given pid is over.
func (w *watcher) untilExit(pid int) {
	w.t.Helper()
	w.until("exit of the process", func(ev domain.Event) bool {
		return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
	})
}

// about returns the alerts whose subject has the given pid.
func (w *watcher) about(pid int) []detect.Alert {
	var found []detect.Alert
	for _, a := range w.alerts {
		if a.Process.Key.PID == pidOf(pid) {
			found = append(found, a)
		}
	}
	return found
}

// one returns the only alert about pid and fails the test if there is not
// exactly one.
func (w *watcher) one(pid int) detect.Alert {
	w.t.Helper()
	found := w.about(pid)
	if len(found) != 1 {
		w.t.Fatalf("%d alert(s) about pid %d, want 1: %+v", len(found), pid, found)
	}
	return found[0]
}

// listening returns a TCP socket that waits for connections, as a file.
func listening(t *testing.T) *os.File {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// bound returns a UDP socket with a port and no remote end, as a file, and its
// port.
func bound(t *testing.T, ip net.IP) (*os.File, uint16) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	defer conn.Close()
	f, err := conn.File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

// localPair returns one end of a pair of connected sockets of the machine
// itself.
func localPair(t *testing.T) *os.File {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	near, far := os.NewFile(uintptr(pair[0]), "near"), os.NewFile(uintptr(pair[1]), "far")
	t.Cleanup(func() {
		_ = near.Close()
		_ = far.Close()
	})
	return near
}

func TestProgramStartedOnAConnectionRaisesAnAlert(t *testing.T) {
	requireKernel(t)
	client, _, _, remote := connected(t, "tcp4", "127.0.0.1:0")
	w := watch(t)

	// The program is as harmless as one can be. What matters is what its
	// standard descriptors are when it starts.
	cmd := exec.Command(program(t, "true"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = client, client, client
	pid := run(t, cmd)
	w.untilExit(pid)

	a := w.one(pid)
	if a.Rule != detect.DirectShell || a.Change != detect.Opened || a.Severity != detect.SeverityHigh || a.Trigger != domain.KindExec {
		t.Errorf("alert = rule %s, %s, %s, on %s; want R1, opened, high, on exec", a.Rule, a.Change, a.Severity, a.Trigger)
	}
	if a.Peer != remote {
		t.Errorf("peer = %s, want %s", a.Peer, remote)
	}
	if a.Root != a.Process.Key || a.Signals != 1 {
		t.Errorf("root = %+v with %d signal(s), want the process itself with 1", a.Root, a.Signals)
	}
	if len(a.Reasons) != 1 || !strings.Contains(a.Reasons[0], "standard input and output are a TCP socket connected to") {
		t.Errorf("reasons = %q", a.Reasons)
	}
	// The alert says where the process came from: this test started it.
	if len(a.Lineage) < 2 || a.Lineage[0].Key != a.Process.Key || a.Lineage[1].Key.PID != pidOf(os.Getpid()) {
		t.Errorf("lineage = %+v, want the process and then this test", a.Lineage)
	}
	if !a.Complete {
		t.Errorf("the lineage of %d processes does not reach the first process of the machine", len(a.Lineage))
	}
}

func TestSeverityFollowsWhatTheConnectionIsUsedFor(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()

	tests := []struct {
		name           string
		program        string
		in, out, errFD *os.File
		want           detect.Severity
	}{
		{name: "reads and answers", program: "true", in: client, out: client, errFD: null, want: detect.SeverityHigh},
		{name: "reads and answers on standard error", program: "true", in: client, out: null, errFD: client, want: detect.SeverityHigh},
		{name: "only reads", program: "true", in: client, out: null, errFD: null, want: detect.SeverityMedium},
		{name: "only writes", program: "true", in: null, out: client, errFD: null, want: detect.SeverityLow},
		{name: "only writes its errors", program: "true", in: null, out: null, errFD: client, want: detect.SeverityLow},
		{name: "a shell that reads and answers", program: "sh", in: client, out: client, errFD: client, want: detect.SeverityCritical},
		{name: "a shell that only reads", program: "sh", in: client, out: null, errFD: null, want: detect.SeverityHigh},
		{name: "a shell that only writes", program: "sh", in: null, out: client, errFD: null, want: detect.SeverityLow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := watch(t)
			cmd := exec.Command(program(t, tt.program))
			if tt.program == "sh" {
				cmd.Args = append(cmd.Args, "-c", "exit 0")
			}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = tt.in, tt.out, tt.errFD
			pid := run(t, cmd)
			w.untilExit(pid)
			if a := w.one(pid); a.Severity != tt.want || a.Rule != detect.DirectShell {
				t.Errorf("alert = %s %s (%q), want R1 %s", a.Rule, a.Severity, a.Reasons, tt.want)
			}
		})
	}
}

func TestWhatASuspectStartsJoinsItsIncident(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	w := watch(t)

	// A shell on a connection creates a child and runs two programs. Every one
	// of them holds the connection, and all of it is one incident.
	script := "(exit 7); " + program(t, "true") + "; " + program(t, "true") + "; exit 0"
	cmd := exec.Command(program(t, "sh"), "-c", script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = client, client, client
	pid := run(t, cmd)
	w.untilExit(pid)

	a := w.one(pid)
	if a.Change != detect.Opened || a.Severity != detect.SeverityCritical {
		t.Errorf("alert = %s %s, want opened critical", a.Change, a.Severity)
	}
	for _, other := range w.alerts {
		if other.Incident == a.Incident && other.Process.Key != a.Process.Key {
			t.Errorf("a second alert in the incident, about %q: %q", other.Process.Comm, other.Reasons)
		}
	}
	// The shell at its exec, and then each child at its creation and the two
	// programs at their exec.
	if got := w.engine.Stats().Signals; got < 4 {
		t.Errorf("%d signal(s) counted, want at least 4", got)
	}
	if open := w.engine.Open(); open != 0 {
		t.Errorf("%d incident(s) still open after the last process exited", open)
	}
}

func TestIncidentEscalatesWhenAShellTakesOver(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	w := watch(t)

	// env starts on the connection and then becomes a shell: the same process,
	// two executions.
	cmd := exec.Command(program(t, "env"), program(t, "sh"), "-c", "exit 0")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = client, client, client
	pid := run(t, cmd)
	w.untilExit(pid)

	got := w.about(pid)
	if len(got) != 2 {
		t.Fatalf("%d alert(s), want 2: %+v", len(got), got)
	}
	first, second := got[0], got[1]
	if first.Change != detect.Opened || first.Severity != detect.SeverityHigh {
		t.Errorf("first alert = %s %s, want opened high", first.Change, first.Severity)
	}
	if second.Change != detect.Escalated || second.Severity != detect.SeverityCritical || second.Incident != first.Incident {
		t.Errorf("second alert = %s %s in incident %d, want escalated critical in incident %d",
			second.Change, second.Severity, second.Incident, first.Incident)
	}
	if second.Signals != 2 {
		t.Errorf("signals = %d, want 2", second.Signals)
	}
}

func TestSocketsThatCarryNoCommandsRaiseNothing(t *testing.T) {
	requireKernel(t)
	// A server that inherits the socket it accepts on, with its output going
	// to a socket of the machine itself, as a service under a supervisor has.
	listener, local := listening(t), localPair(t)
	w := watch(t)

	cmd := exec.Command(program(t, "true"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = listener, local, local
	pid := run(t, cmd)
	w.untilExit(pid)

	if got := w.about(pid); len(got) != 0 {
		t.Errorf("%d alert(s), want none: %+v", len(got), got)
	}
}

func TestDatagramSocketWithoutARemoteEndIsStillASignal(t *testing.T) {
	requireKernel(t)
	sock, port := bound(t, net.IPv4zero)
	w := watch(t)

	cmd := exec.Command(program(t, "true"))
	cmd.Stdin = sock
	pid := run(t, cmd)
	w.untilExit(pid)

	a := w.one(pid)
	if a.Severity != detect.SeverityMedium || a.Peer != (netip.AddrPort{}) {
		t.Errorf("alert = %s with peer %s, want medium with none", a.Severity, a.Peer)
	}
	want := "standard input is a UDP socket bound to port " + strconv.Itoa(int(port)) + " and not connected"
	if len(a.Reasons) != 1 || a.Reasons[0] != want {
		t.Errorf("reasons = %q, want %q", a.Reasons, want)
	}
}

func TestDatagramSocketThatOnlyReachesThisMachineRaisesNothing(t *testing.T) {
	requireKernel(t)
	sock, _ := bound(t, net.IPv4(127, 0, 0, 1))
	w := watch(t)

	cmd := exec.Command(program(t, "true"))
	cmd.Stdin = sock
	pid := run(t, cmd)
	w.untilExit(pid)

	if got := w.about(pid); len(got) != 0 {
		t.Errorf("%d alert(s), want none: %+v", len(got), got)
	}
}

func TestProcessAlreadyRunningOnAConnectionIsFoundAtStartup(t *testing.T) {
	requireKernel(t)
	client, _, _, remote := connected(t, "tcp4", "127.0.0.1:0")

	// Started before the sensor: nothing saw it being created.
	cmd := exec.Command(program(t, "sleep"), "30")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = client, client, client
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := cmd.Process.Pid

	w := watchAlone(t)
	w.until("snapshot of the process", func(ev domain.Event) bool {
		return ev.Kind == domain.KindSnapshot && ev.Snapshot.Key.PID == pidOf(pid)
	})

	a := w.one(pid)
	if a.Trigger != domain.KindSnapshot || a.Severity != detect.SeverityHigh || a.Peer != remote {
		t.Errorf("alert = on %s, %s, peer %s; want on snapshot, high, peer %s", a.Trigger, a.Severity, a.Peer, remote)
	}
}

// A listening socket is not a signal, because it carries no commands. But a
// process that shares the socket can take it out of the listening state and
// try to connect it, behind the back of the program that was started on it.
// Kernels differ in what they allow next: some connect such a socket and some
// refuse, and it is not a matter of how new the kernel is. Of the ones this was
// measured on, 5.15.221 and the 7.0 of Ubuntu connect it, and 6.1.196, 6.6.166,
// 6.12.123, 6.18.70 and 7.3.10 refuse. Either way the socket no longer
// listens, so the shell that sits on it is caught at the first program it
// runs, the same as a process that puts a connection on its own descriptors.
// The test checks that on whatever the running kernel does, and says which it
// was.
func TestSocketThatListenedAndIsConnectedLaterIsCaughtAtTheFirstProgram(t *testing.T) {
	requireKernel(t)
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	port := target.Addr().(*net.TCPAddr).Port

	// A plain TCP socket made here: the listeners of the standard library are
	// Multipath TCP where the kernel has it.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	sock := os.NewFile(uintptr(fd), "listening socket")
	defer sock.Close()
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(t.TempDir(), "gate")
	if err := unix.Mkfifo(gate, 0o600); err != nil {
		t.Fatal(err)
	}
	w := watch(t)

	// A shell with the listening socket as its standard descriptors. It waits
	// at the gate, creating and running nothing, and then runs one program.
	cmd := exec.Command(program(t, "sh"), "-c", `read _ < "$0"; `+program(t, "true")+`; exit 0`, gate)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = sock, sock, sock
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	w.until("the start of the shell", func(ev domain.Event) bool {
		return ev.Kind == domain.KindExec && ev.Exec.Key.PID == pidOf(pid)
	})
	if got := concerning(w, pid); len(got) != 0 {
		t.Fatalf("a shell on a listening socket raised %d alert(s): %+v", len(got), got)
	}

	// Stop listening by connecting the socket to no address, then connect it.
	unspec := unix.RawSockaddr{Family: unix.AF_UNSPEC}
	if _, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&unspec)), unsafe.Sizeof(unspec)); errno != 0 {
		t.Logf("the kernel does not let the socket stop listening: %v", errno)
	}
	connectErr := unix.Connect(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: port})

	// Open the gate: the shell goes on and runs its program.
	if err := os.WriteFile(gate, []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.untilExit(pid)

	got := concerning(w, pid)
	if len(got) == 0 {
		t.Fatalf("the shell ran a program on a socket that no longer listens, and nothing was raised (connect: %v)", connectErr)
	}
	first := got[0]
	if first.Rule != detect.DirectShell {
		t.Errorf("alert = %+v, want R1", first)
	}
	if connectErr != nil {
		t.Logf("this kernel refuses to connect a socket that listened (%v); the socket is left unconnected: %q", connectErr, first.Reasons)
		if first.Peer.IsValid() {
			t.Errorf("peer = %v on a socket that could not be connected", first.Peer)
		}
		return
	}
	t.Logf("this kernel connects a socket that listened: %q", first.Reasons)
	if !first.Peer.IsValid() || int(first.Peer.Port()) != port {
		t.Errorf("peer = %v, want the connection to port %d", first.Peer, port)
	}
}

// concerning returns the alerts about pid or about a process that descends
// from it.
func concerning(w *watcher, pid int) []detect.Alert {
	var found []detect.Alert
	for _, a := range w.alerts {
		for _, link := range a.Lineage {
			if link.Key.PID == pidOf(pid) {
				found = append(found, a)
				break
			}
		}
	}
	return found
}
