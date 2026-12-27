//go:build linux && (amd64 || arm64)

/*
 * @file stdio_kernel_test.go
 * @brief Integration tests of what the kernel programs report about descriptors 0, 1 and 2: the kind of file
 *        behind each and, for a socket, its two ends. The state they look for is made with ordinary system
 *        calls, so no attack tool is needed to exercise it.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Magic numbers of the filesystems the tests meet, from linux/magic.h.
const (
	pipefsMagic = 0x50495045
	sockfsMagic = 0x534f434b
)

// tcpEstablished and tcpListen are states of a TCP socket, from net/tcp_states.h.
const (
	tcpEstablished = 1
	tcpListen      = 10
)

// connected returns the two ends of a TCP connection over the loopback of the
// given network, "tcp4" or "tcp6", as files. The test is skipped when the
// machine does not have that loopback.
func connected(t *testing.T, network, address string) (client, server *os.File, local, remote netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err != nil {
		t.Skipf("no %s loopback here: %v", network, err)
	}
	defer ln.Close()
	conn, err := net.Dial(network, ln.Addr().String())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer accepted.Close()

	// File duplicates the descriptor, so closing the connections above leaves
	// these open.
	client, err = conn.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	server, err = accepted.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	local = conn.LocalAddr().(*net.TCPAddr).AddrPort()
	remote = conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	return client, server, local, remote
}

// wantTCP fails the test unless d is a TCP socket between the two ends.
func wantTCP(t *testing.T, what string, d domain.Descriptor, family uint16, local, remote netip.AddrPort) {
	t.Helper()
	want := domain.Socket{
		Family:   family,
		Type:     domain.SockStream,
		Protocol: unix.IPPROTO_TCP,
		State:    tcpEstablished,
		Local:    local,
		Remote:   remote,
	}
	if d.Type() != domain.FileSocket || d.FSMagic != sockfsMagic || d.Sock != want {
		t.Errorf("%s = %+v\nwant a socket %+v", what, d, want)
	}
	if !d.Sock.Internet() {
		t.Errorf("%s is not seen as able to reach another machine", what)
	}
}

func TestSocketOnStdioIsReportedAtExec(t *testing.T) {
	requireKernel(t)
	client, _, local, remote := connected(t, "tcp4", "127.0.0.1:0")
	r := record(t, Options{})

	cmd := exec.Command(program(t, "true"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = client, client, client
	got := r.exec(run(t, cmd))

	for fd, d := range got.Stdio {
		wantTCP(t, "descriptor "+string(rune('0'+fd)), d, domain.AFInet, local, remote)
	}
	// The three are one socket, and the kernel says so.
	if got.Stdio[0].File != got.Stdio[1].File || got.Stdio[1].File != got.Stdio[2].File || got.Stdio[0].File.IsZero() {
		t.Errorf("the three descriptors are %+v, %+v and %+v, want one file", got.Stdio[0].File, got.Stdio[1].File, got.Stdio[2].File)
	}
}

func TestSocketOnStdioIsReportedOverIPv6(t *testing.T) {
	requireKernel(t)
	client, _, local, remote := connected(t, "tcp6", "[::1]:0")
	r := record(t, Options{})

	cmd := exec.Command(program(t, "true"))
	cmd.Stdin = client
	got := r.exec(run(t, cmd))
	wantTCP(t, "stdin", got.Stdio[0], domain.AFInet6, local, remote)
}

func TestSocketOnStdioIsReportedAtFork(t *testing.T) {
	requireKernel(t)
	client, _, local, remote := connected(t, "tcp4", "127.0.0.1:0")
	r := record(t, Options{})

	// The shell is given the socket and then creates a child, which never
	// executes anything: only its creation shows what it holds.
	cmd := exec.Command(program(t, "sh"), "-c", "(exit 7) ; exit 0")
	cmd.Stdin = client
	pid := run(t, cmd)
	shell := r.exec(pid)

	child := r.wait("a child of the shell", func(ev domain.Event) bool {
		return ev.Kind == domain.KindFork && ev.Fork.Parent == shell.Key
	}).Fork
	wantTCP(t, "stdin of the child", child.Stdio[0], domain.AFInet, local, remote)
}

func TestAcceptedAndListeningSocketsAreReported(t *testing.T) {
	requireKernel(t)
	// The accepting end is what a bind shell hands to its shell.
	_, server, local, remote := connected(t, "tcp4", "127.0.0.1:0")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	listening, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer listening.Close()
	r := record(t, Options{})

	cmd := exec.Command(program(t, "true"))
	cmd.Stdin, cmd.Stdout = server, listening
	got := r.exec(run(t, cmd))

	// Seen from the accepting end the two addresses swap.
	wantTCP(t, "stdin", got.Stdio[0], domain.AFInet, remote, local)
	out := got.Stdio[1].Sock
	if out.State != tcpListen || out.Local != ln.Addr().(*net.TCPAddr).AddrPort() || out.Remote.Port() != 0 {
		t.Errorf("stdout = %+v, want a socket listening on %v with no remote end", out, ln.Addr())
	}
}

func TestOtherSocketsAreToldApart(t *testing.T) {
	requireKernel(t)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	local := os.NewFile(uintptr(pair[0]), "socketpair")
	defer local.Close()
	defer unix.Close(pair[1])

	udp, err := net.Dial("udp4", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	datagram, err := udp.(*net.UDPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	defer datagram.Close()
	r := record(t, Options{})

	cmd := exec.Command(program(t, "true"))
	cmd.Stdin, cmd.Stdout = local, datagram
	got := r.exec(run(t, cmd))

	in := got.Stdio[0]
	if in.Type() != domain.FileSocket || in.Sock.Family != domain.AFUnix || in.Sock.Type != domain.SockStream || in.Sock.Internet() {
		t.Errorf("stdin = %+v, want a local stream socket", in)
	}
	if in.Sock.Local.IsValid() || in.Sock.Remote.IsValid() {
		t.Errorf("stdin = %+v, want no internet addresses for a local socket", in.Sock)
	}
	out := got.Stdio[1].Sock
	want := domain.Socket{
		Family:   domain.AFInet,
		Type:     domain.SockDgram,
		Protocol: unix.IPPROTO_UDP,
		Local:    udp.LocalAddr().(*net.UDPAddr).AddrPort(),
		Remote:   udp.RemoteAddr().(*net.UDPAddr).AddrPort(),
	}
	// The state of a datagram socket is not part of what is promised.
	out.State = 0
	if out != want {
		t.Errorf("stdout = %+v, want %+v", out, want)
	}
}

func TestOrdinaryStdioIsDescribed(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()

	// Standard input is left to the library, which opens /dev/null for it.
	cmd := exec.Command(program(t, "true"))
	cmd.Stdout, cmd.Stderr = file, writer
	got := r.exec(run(t, cmd))

	null := stat(t, os.DevNull)
	in := got.Stdio[0]
	if in.Type() != domain.FileChar || in.Major() != unix.Major(null.Rdev) || in.Minor() != unix.Minor(null.Rdev) || in.File.Ino != null.Ino {
		t.Errorf("stdin = %+v (device %d:%d), want /dev/null, device %d:%d", in, in.Major(), in.Minor(), unix.Major(null.Rdev), unix.Minor(null.Rdev))
	}
	if in.Flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Errorf("stdin was opened with flags %#o, want read only", in.Flags)
	}

	out := got.Stdio[1]
	if out.Type() != domain.FileRegular || out.File.Ino != stat(t, file.Name()).Ino || !out.Sock.IsZero() {
		t.Errorf("stdout = %+v, want the regular file with inode %d", out, stat(t, file.Name()).Ino)
	}
	if out.Flags&unix.O_ACCMODE != unix.O_RDWR {
		t.Errorf("stdout was opened with flags %#o, want read and write", out.Flags)
	}

	var pipe syscall.Stat_t
	if err := syscall.Fstat(int(writer.Fd()), &pipe); err != nil {
		t.Fatal(err)
	}
	errd := got.Stdio[2]
	if errd.Type() != domain.FilePipe || errd.FSMagic != pipefsMagic || errd.File.Ino != pipe.Ino {
		t.Errorf("stderr = %+v, want the pipe with inode %d", errd, pipe.Ino)
	}
}

func TestClosedDescriptorIsReportedAsClosed(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	path := program(t, "true")
	run(t, exec.Command(program(t, "sh"), "-c", "exec "+path+" marker-closed <&-"))
	got := r.wait("the program run without standard input", func(ev domain.Event) bool {
		return ev.Kind == domain.KindExec && len(ev.Exec.Args) == 2 && ev.Exec.Args[1] == "marker-closed"
	}).Exec

	if got.Stdio[0].Open() || got.Stdio[0].Type() != domain.FileNone || got.Stdio[0] != (domain.Descriptor{}) {
		t.Errorf("stdin = %+v, want a closed descriptor", got.Stdio[0])
	}
	if !got.Stdio[1].Open() {
		t.Errorf("stdout = %+v, want it open", got.Stdio[1])
	}
}

func TestSnapshotDescribesStdio(t *testing.T) {
	requireKernel(t)
	client, _, local, remote := connected(t, "tcp4", "127.0.0.1:0")

	// A process that already holds the socket when the sensor starts.
	cmd := exec.Command(program(t, "sleep"), "60")
	cmd.Stdin = client
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	r := record(t, Options{})
	got := r.snapshot(cmd.Process.Pid)
	wantTCP(t, "stdin", got.Stdio[0], domain.AFInet, local, remote)
	if got.Stdio[1].Type() != domain.FileChar {
		t.Errorf("stdout = %+v, want /dev/null", got.Stdio[1])
	}
	// A kernel thread has no descriptors of its own to speak of.
	if kthreadd := r.snapshot(2); kthreadd.Stdio != ([domain.StdioFDs]domain.Descriptor{}) {
		t.Errorf("pid 2 = %+v, want no descriptors", kthreadd.Stdio)
	}
}
