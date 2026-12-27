//go:build linux && (amd64 || arm64)

/*
 * @file lab_test.go
 * @brief The lab: a sensor wired as the command wires it, and the test that runs every technique of the corpus
 *        against it, plays the other end of the shell to make sure the technique really worked, and checks
 *        that the sensor answered what the technique says.
 * @author Santiago Caicedo
 */

package corpus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/adapters/ebpfsource"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Environment of the lab.
const (
	// kernelTestsEnv says the tests are expected to run for real: with it,
	// not being able to load the programs is a failure and not a skip.
	kernelTestsEnv = "SHELLWATCH_KERNEL_TESTS"
	// imageEnv names a container image. With it every technique runs inside
	// a container of that image, and the sensor watches from the host.
	imageEnv = "SHELLWATCH_LAB_IMAGE"
	// blockEnv, when set, makes the sensor of the lab refuse what the first
	// detection calls critical, as `shellwatch run -block` does. A technique
	// that gives no shell because it was refused is then not a failure.
	blockEnv = "SHELLWATCH_LAB_BLOCK"
	// reportEnv names a file to write the results to, as a Markdown table.
	reportEnv = "SHELLWATCH_LAB_REPORT"
)

// Exit statuses that say a technique was not tried.
const (
	// notPossible is the status of a script that found out that the technique
	// cannot be done on this system, for example because the kernel refuses.
	notPossible = 77
	// notInstalled is the status of a container that lacks a program the
	// technique needs.
	notInstalled = 78
)

// How long the lab waits.
const (
	// arrival is for the shell to reach the other end. Some techniques
	// compile a program first.
	arrival = 60 * time.Second
	// answer is for the shell to answer a command.
	answer = 10 * time.Second
	// patience is how long a technique that gave a shell is kept alive for
	// the sensor to say what it expects: longer than the sensor takes to
	// look twice more at a shell that just started.
	patience = 3 * time.Second
	// quiet is for the sensor to have seen everything a technique did.
	quiet = 20 * time.Second
)

// errNotPossible means the script said the technique cannot be done here.
var errNotPossible = errors.New("not possible on this system")

// errNotInstalled means the image lacks a program the technique needs.
var errNotInstalled = errors.New("a program it needs is not in the image")

// errNoLoopback means this machine has no loopback address of the kind a
// technique needs.
var errNoLoopback = errors.New("no loopback of that kind here")

// lab is a running sensor, wired as the command wires it, and what it raised.
type lab struct {
	image string
	// dir holds the scripts, written out where a container can mount them.
	dir string
	// home is the home directory the techniques are given.
	home string
	// host4 and host6, when given, are the addresses the two ends of a
	// technique use in place of the loopback ones.
	host4, host6 string
	// started, when given, is told the process of every technique that is
	// started.
	started func(pid int)

	mu     sync.Mutex
	table  *proctable.Table
	engine *detect.Engine
	alerts []detect.Alert
	// answers is what the kernel said about who holds what since the current
	// technique began, to tell why an alert did not come.
	answers []string
	// changes is every change to a file of the directories of the accounts
	// that the kernel side reported, on the list or not.
	changes []*domain.AccountChange
	exited  map[uint32]bool
	// programs is the path each program was last executed by, under the name
	// the kernel gave the process. Only absolute paths are kept.
	programs map[string]string
	// places counts where the files that were executed are.
	places  places
	readErr error

	// block says that the sensor refuses executions.
	block bool

	runs    int
	results []result
}

// result is what happened with one technique.
type result struct {
	tech     *Technique
	skipped  string
	worked   bool
	measured string
	why      string
	// refused is how many alerts about the technique say that an execution
	// was refused.
	refused int
}

// requireKernel skips the test unless it can load programs into the kernel.
func requireKernel(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	if os.Getenv(kernelTestsEnv) != "" {
		t.Fatalf("%s is set but the test is not running as root", kernelTestsEnv)
	}
	t.Skip("needs root on a kernel with BTF; run `make lab`")
}

// prepare returns a lab with nothing watching yet, and writes the scripts out,
// each under its path.
func prepare(t *testing.T, scripts map[string][]byte) *lab {
	t.Helper()
	l := &lab{image: os.Getenv(imageEnv)}

	// Not the directory of the test, which only root can enter: a container
	// runtime mounts this one.
	dir, err := os.MkdirTemp("", "shellwatch-corpus-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	l.dir, l.home = dir, t.TempDir()
	for name, script := range scripts {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, script, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// open starts the sensor, with the given options for its engine, and writes
// the scripts out, each under its path.
func open(t *testing.T, opts detect.Options, scripts map[string][]byte) *lab {
	t.Helper()
	return openAt(t, opts, scripts, 0)
}

// openAt is open for a sensor that takes the root directory of a process for
// that of the machine: the files of the accounts that it watches are the ones
// below it. With no process it is the first one of the machine, as always.
func openAt(t *testing.T, opts detect.Options, scripts map[string][]byte, rootOf uint32) *lab {
	t.Helper()
	l := prepare(t, scripts)
	l.table = proctable.New(proctable.Options{})
	l.exited, l.programs = make(map[uint32]bool), make(map[string]string)
	l.engine = detect.New(l.table, opts)

	how := ebpfsource.Options{RootOf: rootOf}
	if os.Getenv(blockEnv) != "" {
		l.block = true
		how.Block = &ebpfsource.Block{Shells: detect.NamedShells(), Excepted: opts.Exceptions.Files(detect.DirectShell)}
	}
	src, err := ebpfsource.Open(how)
	if err != nil {
		t.Fatalf("open the sensor: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			ev, err := src.Next(ctx)
			l.mu.Lock()
			if err != nil {
				l.readErr = err
				l.mu.Unlock()
				return
			}
			l.table.Apply(ev)
			l.alerts = append(l.alerts, l.engine.Apply(ev)...)
			// What the engine wants to know about who holds what goes to the
			// sensor, which answers with events.
			for _, q := range l.engine.Questions() {
				src.Ask(q)
			}
			switch ev.Kind {
			case domain.KindExit:
				l.exited[ev.Exit.Proc.PID] = true
			case domain.KindExec:
				l.places.count(ev.Exec)
				if filepath.IsAbs(ev.Exec.Filename) {
					l.programs[ev.Exec.Comm] = ev.Exec.Filename
				}
			case domain.KindHoldings:
				l.answers = append(l.answers, answered(&ev))
			case domain.KindAccount:
				l.changes = append(l.changes, ev.Account)
			default:
			}
			l.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if err := src.Close(); err != nil {
			t.Errorf("close the sensor: %v", err)
		}
	})
	return l
}

// counted returns where the files were that the lab has seen executed so far.
func (l *lab) counted() places {
	l.mu.Lock()
	defer l.mu.Unlock()
	seen := l.places
	seen.systems, seen.inMemory, seen.inTemporary = maps.Clone(seen.systems), slices.Clone(seen.inMemory), slices.Clone(seen.inTemporary)
	return seen
}

// settle returns once the sensor has processed everything that happened so
// far. It runs a program and waits to see it end: the kernel hands events over
// in order, so whatever came before has been seen by then.
func (l *lab) settle(t *testing.T) {
	t.Helper()
	l.mu.Lock()
	clear(l.exited)
	l.mu.Unlock()

	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("run the marker: %v", err)
	}
	pid := uint32(cmd.Process.Pid) //nolint:gosec // pids are positive
	for deadline := time.Now().Add(quiet); ; time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		seen, err := l.exited[pid], l.readErr
		l.mu.Unlock()
		switch {
		case seen:
			return
		case err != nil:
			t.Fatalf("the sensor stopped: %v", err)
		case time.Now().After(deadline):
			t.Fatal("the sensor never reported the end of the marker")
		}
	}
}

// answered puts an answer of the kernel in one line.
func answered(ev *domain.Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d.%03d s: asked about files %v and processes", ev.BootNs/1e9, ev.BootNs/1e6%1000, ev.Holdings.Files)
	for _, p := range ev.Holdings.Procs {
		fmt.Fprintf(&b, " %d", p.PID)
	}
	b.WriteString(", held:")
	for i := range ev.Holdings.Held {
		h := &ev.Holdings.Held[i]
		fmt.Fprintf(&b, " [pid %d fd %d file %v flags %#x", h.Proc.PID, h.FD, h.File, h.Flags)
		if h.Sock.Family != 0 {
			fmt.Fprintf(&b, " socket %s to %s state %d", h.Sock.Local, h.Sock.Remote, h.Sock.State)
		}
		b.WriteString("]")
	}
	return b.String()
}

// explain says what the engine asked and was told since the last mark, and
// what it has counted since it started.
func (l *lab) explain() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return fmt.Sprintf("%d shell(s) watched, %+v\n%s", l.engine.Watched(), l.engine.Stats(), strings.Join(l.answers, "\n"))
}

// mark returns how many alerts there are so far, and forgets the answers of
// the kernel that came before.
func (l *lab) mark() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.answers = nil
	return len(l.alerts)
}

// since returns the alerts raised after a mark.
func (l *lab) since(mark int) []detect.Alert {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]detect.Alert(nil), l.alerts[mark:]...)
}

// attempt is a technique that has been started.
type attempt struct {
	cmd *exec.Cmd
	// gone receives the exit status of the script when it ends.
	gone chan int
	// container is the name of the container the technique runs in, if any,
	// and containerID the id that the engine gave it, once it is known.
	container   string
	containerID string
	output      *os.File
	// held is the end of the connection that the lab has. It stays open for
	// as long as the technique runs: many relays end when it is closed.
	held io.Closer
}

// start runs the script of a technique against host and port.
func (l *lab) start(t *testing.T, tech *Technique, host string, port int) *attempt {
	t.Helper()
	output, err := os.CreateTemp(t.TempDir(), "output-")
	if err != nil {
		t.Fatal(err)
	}
	a := &attempt{gone: make(chan int, 1), output: output}
	script, where := tech.Name+".sh", strconv.Itoa(port)
	if l.image == "" {
		a.cmd = exec.Command("/bin/sh", filepath.Join(l.dir, script), host, where)
		a.cmd.Dir = "/"
		// A clean environment: nothing of whoever runs the lab reaches the
		// shells it starts.
		a.cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + l.home, "LANG=C"}
		// A session of its own, so that everything the technique leaves
		// behind can be ended together.
		a.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	} else {
		l.runs++
		a.container = fmt.Sprintf("shellwatch-lab-%d-%d", os.Getpid(), l.runs)
		// The container shares the network of the host, so that the loopback
		// address is the same on both sides, and nothing else. Its first
		// process outlives the script: some techniques leave their shell
		// running and exit, and a container ends with its first process.
		const keep = `for tool in $NEEDS; do command -v "$tool" >/dev/null || exit 78; done
/bin/sh "$0" "$@"; status=$?; [ "$status" = 77 ] && exit 77; exec sleep 300`
		a.cmd = exec.Command("docker", "run", "--rm", "--name", a.container, "--network", "host",
			"--env", "NEEDS="+strings.Join(tech.Needs, " "), "--volume", l.dir+":/corpus:ro",
			l.image, "/bin/sh", "-c", keep, "/corpus/"+script, host, where)
	}
	// A file and not a pipe: a shell left behind would keep a pipe open.
	a.cmd.Stdout, a.cmd.Stderr = output, output
	if err := a.cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", tech.Name, err)
	}
	if l.started != nil {
		l.started(a.cmd.Process.Pid)
	}
	go func() {
		_ = a.cmd.Wait()
		a.gone <- a.cmd.ProcessState.ExitCode()
	}()
	return a
}

// inContainer reports whether an alert is about a process of the container
// that the technique runs in. The alerts say the id of a container and the lab
// chose its name, so the engine is asked for the id, while the container is
// there. It is asked only for an alert about a file with no name: an implant
// has the connection on a socket of its own, so the port does not lead to it.
func (a *attempt) inContainer(alert *detect.Alert) bool {
	if a.container == "" || alert.Container == "" {
		return false
	}
	if a.containerID == "" {
		out, err := exec.Command("docker", "inspect", "--format", "{{.Id}}", a.container).Output()
		if err != nil {
			return false
		}
		a.containerID = strings.TrimSpace(string(out))
	}
	return alert.Container == a.containerID
}

// refused returns why the technique was not tried, if the script has ended
// saying so, and nil otherwise.
func (a *attempt) refused() error {
	select {
	case status := <-a.gone:
		a.gone <- status
		switch status {
		case notPossible:
			return errNotPossible
		case notInstalled:
			return errNotInstalled
		}
	default:
	}
	return nil
}

// gaveUp waits a moment for the script to end and returns why the technique
// was not tried, if the script says so. Some scripts cannot tell that the
// technique is not possible here until they have connected and seen the shell
// fail.
func (a *attempt) gaveUp() error {
	select {
	case status := <-a.gone:
		a.gone <- status
		return a.refused()
	case <-time.After(answer):
		return nil
	}
}

// end stops everything the technique started and returns what it printed.
func (a *attempt) end() string {
	if a.held != nil {
		// A shell that left the process group of the script ends with its
		// connection.
		_ = a.held.Close()
	}
	if a.container != "" {
		_ = exec.Command("docker", "rm", "--force", a.container).Run()
	} else {
		_ = syscall.Kill(-a.cmd.Process.Pid, syscall.SIGKILL)
	}
	select {
	case <-a.gone:
	case <-time.After(quiet):
	}
	printed, _ := os.ReadFile(a.output.Name())
	_ = a.output.Close()
	const most = 600
	if len(printed) > most {
		printed = printed[len(printed)-most:]
	}
	return strings.TrimSpace(string(printed))
}

// question returns a command for the shell and the answer only a shell that
// ran it can give. The answer is not in the command, so a terminal echoing the
// command back is not taken for the shell.
func question(builtin bool) (command, want string) {
	a, b := 100000+rand.IntN(900000), 100000+rand.IntN(900000)
	if builtin {
		return fmt.Sprintf("echo $((%d+%d))\n", a, b), strconv.Itoa(a + b)
	}
	return fmt.Sprintf("expr %d + %d\n", a, b), strconv.Itoa(a + b)
}

// wire is the two directions of a conversation with a shell.
type wire struct {
	send func([]byte) error
	// recv reads what the shell sent, waiting until the given time.
	recv func(until time.Time) ([]byte, error)
}

// ask sends a command down the wire and reports whether the shell answered.
// heard is what came back. The shell is not told to exit: it has to be there
// while the sensor is given its time, and end stops it.
func ask(w wire, builtin bool) (answered bool, heard []byte) {
	command, want := question(builtin)
	// Let the shell print whatever it prints when it starts.
	time.Sleep(300 * time.Millisecond)
	if err := w.send([]byte(command)); err != nil {
		return false, nil
	}
	for deadline := time.Now().Add(answer); time.Now().Before(deadline) && !bytes.Contains(heard, []byte(want)); {
		data, err := w.recv(time.Now().Add(250 * time.Millisecond))
		heard = append(heard, data...)
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
	}
	return bytes.Contains(heard, []byte(want)), heard
}

// overStream is the wire of a TCP connection.
func overStream(conn net.Conn) wire {
	return wire{
		send: func(data []byte) error {
			_, err := conn.Write(data)
			return err
		},
		recv: func(until time.Time) ([]byte, error) {
			buf := make([]byte, 4096)
			_ = conn.SetReadDeadline(until)
			n, err := conn.Read(buf)
			return buf[:n], err
		},
	}
}

// overDatagrams is the wire of a UDP socket talking to peer. A shell reads its
// input a byte at a time and each read takes a whole datagram, so every byte
// travels in a datagram of its own.
func overDatagrams(pc net.PacketConn, peer net.Addr) wire {
	return wire{
		send: func(data []byte) error {
			for i := range data {
				if _, err := pc.WriteTo(data[i:i+1], peer); err != nil {
					return err
				}
			}
			return nil
		},
		recv: func(until time.Time) ([]byte, error) {
			buf := make([]byte, 4096)
			_ = pc.SetReadDeadline(until)
			n, _, err := pc.ReadFrom(buf)
			return buf[:n], err
		},
	}
}

// loopback returns the address of this machine for a mode.
func loopback(m Mode) (network, host string) {
	switch m {
	case ReverseTCP6:
		return "tcp6", "::1"
	case ReverseUDP:
		return "udp4", "127.0.0.1"
	default:
		return "tcp4", "127.0.0.1"
	}
}

// address returns the network and the address the two ends of a technique use:
// the loopback ones, unless the lab was given others.
func (l *lab) address(m Mode) (network, host string) {
	network, host = loopback(m)
	switch {
	case m == ReverseTCP6 && l.host6 != "":
		host = l.host6
	case m != ReverseTCP6 && l.host4 != "":
		host = l.host4
	}
	return network, host
}

// meet plays the other end of a technique: it waits for the shell, or goes to
// it, asks it a question and reports whether it answered. port is the one the
// technique used.
func (l *lab) meet(t *testing.T, tech *Technique) (port int, a *attempt, answered bool, heard []byte, err error) {
	t.Helper()
	network, host := l.address(tech.Mode)
	deadline := time.Now().Add(arrival)

	switch tech.Mode {
	case ReverseTCP, ReverseTCP6:
		ln, err := net.Listen(network, net.JoinHostPort(host, "0"))
		if err != nil {
			return 0, nil, false, nil, fmt.Errorf("%w: %s: %v", errNoLoopback, network, err) //nolint:errorlint // one error is enough to wrap
		}
		defer ln.Close()
		port = ln.Addr().(*net.TCPAddr).Port
		a = l.start(t, tech, host, port)
		for {
			_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond))
			conn, err := ln.Accept()
			if err == nil {
				a.held = conn
				answered, heard = ask(overStream(conn), tech.Builtin)
				return port, a, answered, heard, nil
			}
			if err := a.refused(); err != nil {
				return port, a, false, nil, err
			}
			if time.Now().After(deadline) {
				return port, a, false, nil, errors.New("nothing connected")
			}
		}

	case ReverseUDP:
		pc, err := net.ListenPacket(network, net.JoinHostPort(host, "0"))
		if err != nil {
			return 0, nil, false, nil, fmt.Errorf("%w: %s: %v", errNoLoopback, network, err) //nolint:errorlint // one error is enough to wrap
		}
		port = pc.LocalAddr().(*net.UDPAddr).Port
		a = l.start(t, tech, host, port)
		a.held = pc
		for {
			// The first datagram says where the shell is.
			_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, peer, err := pc.ReadFrom(make([]byte, 4096))
			if err == nil {
				answered, heard = ask(overDatagrams(pc, peer), tech.Builtin)
				return port, a, answered, heard, nil
			}
			if err := a.refused(); err != nil {
				return port, a, false, nil, err
			}
			if time.Now().After(deadline) {
				return port, a, false, nil, errors.New("nothing arrived")
			}
		}

	default: // BindTCP
		// A port that is free now; the technique listens on it.
		probe, err := net.Listen(network, net.JoinHostPort(host, "0"))
		if err != nil {
			return 0, nil, false, nil, fmt.Errorf("%w: %s: %v", errNoLoopback, network, err) //nolint:errorlint // one error is enough to wrap
		}
		port = probe.Addr().(*net.TCPAddr).Port
		_ = probe.Close()
		a = l.start(t, tech, host, port)
		for {
			conn, err := net.DialTimeout(network, net.JoinHostPort(host, strconv.Itoa(port)), time.Second)
			if err == nil {
				a.held = conn
				answered, heard = ask(overStream(conn), tech.Builtin)
				return port, a, answered, heard, nil
			}
			if err := a.refused(); err != nil {
				return port, a, false, nil, err
			}
			if time.Now().After(deadline) {
				return port, a, false, nil, errors.New("nothing listened")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// uses reports whether an alert is about a socket with the given port at
// either end: one of the standard descriptors of its subject, or the
// connection of a process that relays for it.
func uses(a *detect.Alert, port int) bool {
	on := func(sock *domain.Socket) bool {
		return int(sock.Local.Port()) == port || int(sock.Remote.Port()) == port
	}
	for i := range a.Process.Stdio {
		if on(&a.Process.Stdio[i].Sock) {
			return true
		}
	}
	for i := range a.Relays {
		if on(&a.Relays[i].Socket) {
			return true
		}
	}
	return false
}

// descends reports whether the subject of an alert is the process pid or
// descends from it.
func descends(a *detect.Alert, pid int) bool {
	for i := range a.Lineage {
		if int(a.Lineage[i].Key.PID) == pid {
			return true
		}
	}
	return false
}

// try runs one technique and checks what the sensor said about it.
func (l *lab) try(t *testing.T, tech *Technique) {
	res := result{tech: tech}
	defer func() { l.results = append(l.results, res) }()

	if l.image == "" {
		for _, tool := range tech.Needs {
			if _, err := exec.LookPath(tool); err != nil {
				res.skipped = tool + " is not installed"
				t.Skip(res.skipped)
			}
		}
	}
	l.settle(t)
	mark := l.mark()

	port, a, answered, heard, err := l.meet(t, tech)
	if errors.Is(err, errNoLoopback) {
		res.skipped = err.Error()
		t.Skip(res.skipped)
	}
	if err == nil && !answered {
		err = a.gaveUp()
	}
	if answered {
		l.linger(tech, mark, port, a)
	}
	printed := a.end()
	l.settle(t)
	if errors.Is(err, errNotPossible) || errors.Is(err, errNotInstalled) {
		res.skipped = err.Error()
		t.Skipf("%s: %s", res.skipped, printed)
	}
	res.worked = answered
	var mine []detect.Alert
	res.measured, mine = l.verdict(mark, port, a)
	if len(mine) > 0 {
		res.why = strings.Join(mine[0].Reasons, "; ")
	}
	for i := range mine {
		if mine[i].Refused != nil {
			res.refused++
		}
	}
	// A shell that the sensor refused is what was asked of it.
	if !answered && res.refused == 0 {
		t.Errorf("the technique did not give a working shell here (%v)\nthe shell said: %q\nthe script printed: %q", err, heard, printed)
	}
	if want := tech.Expected(); res.measured != want {
		t.Errorf("the sensor said %q, the technique expects %q\nalerts: %+v\nevery alert since it started: %+v\nthe sensor: %s", res.measured, want, mine, l.since(mark), l.explain())
	}
	if tech.Alert && !slices.ContainsFunc(mine, func(alert detect.Alert) bool { return string(alert.Rule) == tech.Rule }) {
		t.Errorf("no alert of this technique was raised by %s, the detection it names\nalerts: %+v", tech.Rule, mine)
	}
	if tech.Also != "" {
		by := func(rule string) int {
			return slices.IndexFunc(mine, func(alert detect.Alert) bool { return string(alert.Rule) == rule })
		}
		switch first, second := by(tech.Rule), by(tech.Also); {
		case second < 0:
			t.Errorf("no alert of this technique was raised by %s, which it also names\nalerts: %+v", tech.Also, mine)
		case first >= 0 && mine[first].Incident != mine[second].Incident:
			t.Errorf("%s and %s raised their alerts in two incidents, %d and %d", tech.Rule, tech.Also, mine[first].Incident, mine[second].Incident)
		}
	}
}

// verdict returns what the sensor said about a technique since a mark, in the
// words a technique declares what it expects, and the alerts that are about
// it: those about a process on the socket of this run, or about one that
// descends from the script, or about one in the container of this run.
func (l *lab) verdict(mark, port int, a *attempt) (string, []detect.Alert) {
	var mine []detect.Alert
	var highest detect.Severity
	for _, alert := range l.since(mark) {
		if uses(&alert, port) || (l.image == "" && descends(&alert, a.cmd.Process.Pid)) ||
			(alert.Rule == detect.NamelessProgram && a.inContainer(&alert)) {
			mine = append(mine, alert)
			highest = max(highest, alert.Severity)
		}
	}
	if len(mine) == 0 {
		return "none", nil
	}
	return "alert, " + highest.String(), mine
}

// linger keeps a technique that gave a shell alive until the sensor has said
// what the technique expects, and no longer than patience.
//
// A shell that holds the connection itself is seen the instant it starts. One
// that is driven through another process is seen when the sensor asks who
// holds the other end, and the sensor asks again a little later, because the
// relay may connect after the shell starts. Ending the technique the moment
// it answers would measure the lab and not the sensor: no intrusion lasts a
// few milliseconds. A technique that expects nothing is given the whole time,
// so that an alert that should not come has the chance to.
func (l *lab) linger(tech *Technique, mark, port int, a *attempt) {
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if said, _ := l.verdict(mark, port, a); tech.Alert && said == tech.Expected() {
			return
		}
	}
}

// report prints what happened with every technique and, if asked, writes it
// to a file.
func (l *lab) report(t *testing.T) {
	t.Helper()
	var uts unix.Utsname
	_ = unix.Uname(&uts)
	where := "kernel " + unix.ByteSliceToString(uts.Release[:])
	if l.image != "" {
		where += ", in a container"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Measured on %s.\n\n", where)
	b.WriteString("| Technique | Expected | Measured | First reason given |\n| --- | --- | --- | --- |\n")
	for _, res := range l.results {
		measured := res.measured
		switch {
		case res.skipped != "":
			measured = "not run: " + res.skipped
		case !res.worked && res.refused > 0:
			measured += " (refused: no shell)"
		case !res.worked:
			measured += " (the shell did not work)"
		case res.refused > 0:
			measured += " (something was refused, and the shell answered)"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", res.tech.Name, res.tech.Expected(), measured, res.why)
	}
	t.Log("\n" + b.String())
	if path := os.Getenv(reportEnv); path != "" {
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Errorf("write the report: %v", err)
		}
	}
}

func TestTechniques(t *testing.T) {
	requireKernel(t)
	list, err := All()
	if err != nil {
		t.Fatal(err)
	}
	scripts := make(map[string][]byte, len(list))
	for i := range list {
		scripts[list[i].Name+".sh"] = list[i].Script
	}
	l := open(t, detect.Options{}, scripts)
	for i := range list {
		tech := &list[i]
		t.Run(tech.Name, func(t *testing.T) { l.try(t, tech) })
	}
	l.report(t)
	seen := l.counted()
	t.Logf("where the files were that were executed while the techniques ran:\n\n%s", seen.String())
}
