/*
 * @file directshell_test.go
 * @brief Tests of R1: which descriptors count, how severe each combination is, and the words it says.
 * @author Santiago Caicedo
 */

package detect

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Inode modes of the kinds of file the tests use.
const (
	modeSock = 0o140777
	modeFIFO = 0o010600
	modeChar = 0o020620
	modeReg  = 0o100644
)

// stateEstablished and stateListening are socket states of the kernel.
const (
	stateEstablished = 1
	stateListening   = 10
)

var (
	localEnd  = netip.MustParseAddrPort("10.0.0.5:40000")
	remoteEnd = netip.MustParseAddrPort("10.0.0.9:4444")
)

// sockFD returns a descriptor that is the given socket.
func sockFD(s domain.Socket) domain.Descriptor {
	return domain.Descriptor{Mode: modeSock, Sock: s}
}

// tcpFD returns a connected TCP socket over IPv4.
func tcpFD() domain.Descriptor {
	return sockFD(domain.Socket{
		Family: domain.AFInet, Type: domain.SockStream, Protocol: protoTCP,
		State: stateEstablished, Local: localEnd, Remote: remoteEnd,
	})
}

// listenFD returns a listening TCP socket.
func listenFD() domain.Descriptor {
	return sockFD(domain.Socket{
		Family: domain.AFInet, Type: domain.SockStream, Protocol: protoTCP,
		State: stateListening, Local: localEnd,
	})
}

// ttyFD returns a terminal.
func ttyFD() domain.Descriptor { return domain.Descriptor{Mode: modeChar, Rdev: 136 << 20} }

// pipeFD returns a pipe.
func pipeFD() domain.Descriptor { return domain.Descriptor{Mode: modeFIFO} }

// unixFD returns a local socket.
func unixFD() domain.Descriptor {
	return sockFD(domain.Socket{Family: domain.AFUnix, Type: domain.SockStream, State: stateEstablished})
}

func TestOnlyInternetSocketsThatDoNotListenAreConduits(t *testing.T) {
	v6 := domain.Socket{
		Family: domain.AFInet6, Type: domain.SockStream, Protocol: protoTCP, State: stateEstablished,
		Local: netip.MustParseAddrPort("[::1]:1"), Remote: netip.MustParseAddrPort("[::1]:2"),
	}
	tests := []struct {
		name string
		fd   domain.Descriptor
		want bool
	}{
		{"IPv4", tcpFD(), true},
		{"IPv6", sockFD(v6), true},
		{"unconnected TCP", sockFD(domain.Socket{Family: domain.AFInet, Type: domain.SockStream, Protocol: protoTCP, State: 7}), true},
		{"bound UDP", sockFD(domain.Socket{Family: domain.AFInet, Type: domain.SockDgram, Protocol: protoUDP, State: 7, Local: localEnd}), true},
		{"UDP on a loopback address", sockFD(domain.Socket{Family: domain.AFInet, Type: domain.SockDgram, Protocol: protoUDP, State: 7, Local: netip.MustParseAddrPort("127.0.0.11:40299")}), false},
		{"listening", listenFD(), false},
		{"AF_UNIX", unixFD(), false},
		{"netlink", sockFD(domain.Socket{Family: domain.AFNetlink, Type: domain.SockDgram}), false},
		{"packet", sockFD(domain.Socket{Family: domain.AFPacket}), false},
		{"pipe", pipeFD(), false},
		{"regular file", domain.Descriptor{Mode: modeReg}, false},
		{"terminal", ttyFD(), false},
		{"closed", domain.Descriptor{}, false},
		{"closed with socket facts left over", domain.Descriptor{Sock: tcpFD().Sock}, false},
		{"a file with socket facts", domain.Descriptor{Mode: modeReg, Sock: tcpFD().Sock}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := conduit(tt.fd); got != tt.want {
				t.Errorf("conduit = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestSeverityFollowsWhichDescriptorsAreTheNetwork(t *testing.T) {
	const words = "a TCP socket connected to 10.0.0.9 port 4444"
	// Every combination of the three descriptors being a socket or a terminal.
	tests := []struct {
		name     string
		sockets  [domain.StdioFDs]bool
		fires    bool
		severity Severity
		reason   string
	}{
		{name: "none", sockets: [3]bool{false, false, false}},
		{"stdin", [3]bool{true, false, false}, true, SeverityMedium, "standard input is " + words},
		{"stdout", [3]bool{false, true, false}, true, SeverityLow, "standard output is " + words},
		{"stderr", [3]bool{false, false, true}, true, SeverityLow, "standard error is " + words},
		{"stdin and stdout", [3]bool{true, true, false}, true, SeverityHigh, "standard input and output are " + words},
		{"stdin and stderr", [3]bool{true, false, true}, true, SeverityHigh, "standard input and error are " + words},
		{"stdout and stderr", [3]bool{false, true, true}, true, SeverityLow, "standard output is " + words},
		{"all three", [3]bool{true, true, true}, true, SeverityHigh, "standard input and output are " + words},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &domain.Process{}
			for fd, isSocket := range tt.sockets {
				p.Stdio[fd] = ttyFD()
				if isSocket {
					p.Stdio[fd] = tcpFD()
				}
			}
			f, ok := directShell(p, "/usr/bin/cat")
			if ok != tt.fires {
				t.Fatalf("fires = %t, want %t", ok, tt.fires)
			}
			if !tt.fires {
				return
			}
			if f.rule != DirectShell || f.severity != tt.severity || f.peer != remoteEnd {
				t.Errorf("finding = %+v, want rule %s, severity %s, peer %v", f, DirectShell, tt.severity, remoteEnd)
			}
			if !slices.Equal(f.reasons, []string{tt.reason}) {
				t.Errorf("reasons = %q, want %q", f.reasons, tt.reason)
			}
		})
	}
}

func TestAnInterpreterThatReadsTheNetworkIsOneStepWorse(t *testing.T) {
	tests := []struct {
		name     string
		fds      []int
		program  string
		severity Severity
		hinted   bool
	}{
		{"stdin only", []int{0}, "/bin/bash", SeverityHigh, true},
		{"stdin and stdout", []int{0, 1}, "/usr/bin/python3.12", SeverityCritical, true},
		{"stdin and stderr", []int{0, 2}, "sh", SeverityCritical, true},
		{"stdout only", []int{1}, "/bin/bash", SeverityLow, false},
		{"stderr only", []int{2}, "/bin/bash", SeverityLow, false},
		{"stdout and stderr", []int{1, 2}, "/bin/bash", SeverityLow, false},
		{"not an interpreter", []int{0, 1}, "/usr/bin/nc", SeverityHigh, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &domain.Process{}
			for _, fd := range tt.fds {
				p.Stdio[fd] = tcpFD()
			}
			f, ok := directShell(p, tt.program)
			if !ok || f.severity != tt.severity {
				t.Fatalf("finding = %+v, %t, want severity %s", f, ok, tt.severity)
			}
			hint := len(f.reasons) == 2 && strings.HasPrefix(f.reasons[1], "the program is named like a shell or a script interpreter: ")
			if hint != tt.hinted {
				t.Errorf("reasons = %q, want the hint %t", f.reasons, tt.hinted)
			}
		})
	}
}

func TestKernelThreadsAreNeverFindings(t *testing.T) {
	p := &domain.Process{KernelThread: true, Stdio: [3]domain.Descriptor{tcpFD(), tcpFD(), tcpFD()}}
	if f, ok := directShell(p, "sh"); ok {
		t.Errorf("finding = %+v, want none", f)
	}
}

func TestOrdinaryDescriptorsAreNotFindings(t *testing.T) {
	p := &domain.Process{Stdio: [3]domain.Descriptor{listenFD(), unixFD(), pipeFD()}}
	if f, ok := directShell(p, "/bin/sh"); ok {
		t.Errorf("finding = %+v, want none", f)
	}
}

func TestTwoSocketsAreEachDescribed(t *testing.T) {
	// The descriptors of a real process name the file behind each, which is
	// what tells one socket from two.
	input := tcpFD()
	input.File = domain.FileID{Dev: 9, Ino: 100}
	output := tcpFD()
	output.File = domain.FileID{Dev: 9, Ino: 200}
	output.Sock.Remote = netip.MustParseAddrPort("192.0.2.7:53")
	waiting := input
	waiting.Sock.State = 7
	waiting.Sock.Remote = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)

	tests := []struct {
		name   string
		stdio  [3]domain.Descriptor
		reason string
		peer   netip.AddrPort
	}{
		{
			name:   "one socket on both",
			stdio:  [3]domain.Descriptor{input, input, input},
			reason: "standard input and output are a TCP socket connected to " + remoteEnd.Addr().String() + " port 4444",
			peer:   remoteEnd,
		},
		{
			name:  "two connections",
			stdio: [3]domain.Descriptor{input, output, ttyFD()},
			reason: "standard input is a TCP socket connected to " + remoteEnd.Addr().String() + " port 4444" +
				" and standard output is a TCP socket connected to 192.0.2.7 port 53",
			peer: remoteEnd,
		},
		{
			name:  "the second on standard error",
			stdio: [3]domain.Descriptor{input, ttyFD(), output},
			reason: "standard input is a TCP socket connected to " + remoteEnd.Addr().String() + " port 4444" +
				" and standard error is a TCP socket connected to 192.0.2.7 port 53",
			peer: remoteEnd,
		},
		{
			name:  "input not connected yet",
			stdio: [3]domain.Descriptor{waiting, output, ttyFD()},
			reason: "standard input is a TCP socket bound to port " + strconv.Itoa(int(localEnd.Port())) + " and not connected" +
				" and standard output is a TCP socket connected to 192.0.2.7 port 53",
			peer: netip.MustParseAddrPort("192.0.2.7:53"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := directShell(&domain.Process{Stdio: tt.stdio}, "/usr/bin/nc")
			if !ok || f.severity != SeverityHigh {
				t.Fatalf("finding = %+v, %v; want one of high severity", f, ok)
			}
			if len(f.reasons) != 1 || f.reasons[0] != tt.reason {
				t.Errorf("reasons = %q\nwant    [%q]", f.reasons, tt.reason)
			}
			if f.peer != tt.peer {
				t.Errorf("peer = %s, want %s", f.peer, tt.peer)
			}
		})
	}
}

func TestPeerIsTheRemoteEndWhenThereIsOne(t *testing.T) {
	unconnected := tcpFD()
	unconnected.Sock.Remote = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	bare := sockFD(domain.Socket{Family: domain.AFInet})

	zoned := tcpFD()
	zoned.Sock.Family = domain.AFInet6
	zoned.Sock.Remote = netip.AddrPortFrom(netip.MustParseAddr("fe80::1").WithZone("evil\x1b[2J"), 4444)

	tests := []struct {
		name string
		fd   domain.Descriptor
		want netip.AddrPort
	}{
		{"connected", tcpFD(), remoteEnd},
		{"not connected", unconnected, netip.AddrPort{}},
		{"no address at all", bare, netip.AddrPort{}},
		{"a zone is dropped", zoned, netip.MustParseAddrPort("[fe80::1]:4444")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &domain.Process{Stdio: [3]domain.Descriptor{tt.fd}}
			f, ok := directShell(p, "cat")
			if !ok || f.peer != tt.want {
				t.Errorf("peer = %v (fired %t), want %v", f.peer, ok, tt.want)
			}
			for _, r := range f.reasons {
				if strings.ContainsAny(r, "\x1b%") || strings.Contains(r, "evil") {
					t.Errorf("the zone reached a reason: %q", r)
				}
			}
		})
	}
}

func TestDescribeSaysWhatTheSocketIs(t *testing.T) {
	tcp := tcpFD().Sock
	tests := []struct {
		name   string
		socket domain.Socket
		want   string
	}{
		{"connected TCP", tcp, "a TCP socket connected to 10.0.0.9 port 4444"},
		{
			"connected UDP",
			domain.Socket{Type: domain.SockDgram, Protocol: protoUDP, Remote: remoteEnd},
			"a UDP socket connected to 10.0.0.9 port 4444",
		},
		{
			"connected IPv6 with a zone",
			domain.Socket{Type: domain.SockStream, Protocol: protoTCP, Remote: netip.AddrPortFrom(netip.MustParseAddr("fe80::1").WithZone("eth0"), 22)},
			"a TCP socket connected to fe80::1 port 22",
		},
		{
			"connected MPTCP",
			domain.Socket{Type: domain.SockStream, Protocol: protoMPTCP, Remote: remoteEnd},
			"an MPTCP socket connected to 10.0.0.9 port 4444",
		},
		{"datagram that claims to be MPTCP", domain.Socket{Type: domain.SockDgram, Protocol: protoMPTCP}, "a network socket that is not connected"},
		{"raw", domain.Socket{Type: 3, Protocol: 1, Remote: remoteEnd}, "a network socket connected to 10.0.0.9 port 4444"},
		{"stream that is not TCP", domain.Socket{Type: domain.SockStream, Protocol: 132}, "a network socket that is not connected"},
		{"datagram that is not UDP", domain.Socket{Type: domain.SockDgram, Protocol: protoTCP}, "a network socket that is not connected"},
		{"bound", domain.Socket{Type: domain.SockDgram, Protocol: protoUDP, Local: localEnd}, "a UDP socket bound to port 40000 and not connected"},
		{
			"bound with an empty remote end",
			domain.Socket{Type: domain.SockStream, Protocol: protoTCP, Local: localEnd, Remote: netip.AddrPortFrom(netip.IPv4Unspecified(), 0)},
			"a TCP socket bound to port 40000 and not connected",
		},
		{
			"address without a port",
			domain.Socket{Type: domain.SockStream, Protocol: protoTCP, Local: netip.MustParseAddrPort("0.0.0.0:0")},
			"a TCP socket that is not connected",
		},
		{"nothing known", domain.Socket{}, "a network socket that is not connected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describe(tt.socket); got != tt.want {
				t.Errorf("describe = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInterpretersAreRecognisedByName(t *testing.T) {
	tests := []struct {
		program string
		want    string
		ok      bool
	}{
		{program: "sh", want: "sh", ok: true},
		{program: "bash", want: "bash", ok: true},
		{program: "busybox", want: "busybox", ok: true},
		{program: "python", want: "python", ok: true},
		{program: "python3.12", want: "python3.12", ok: true},
		{program: "php8.3", want: "php8.3", ok: true},
		{program: "lua5.4", want: "lua5.4", ok: true},
		{program: "/usr/bin/perl", want: "perl", ok: true},
		{program: "./bin/zsh", want: "zsh", ok: true},
		{program: "../node", want: "node", ok: true},
		{program: "bash" + strings.Repeat("1", 28), want: "bash" + strings.Repeat("1", 28), ok: true},
		{program: "bash" + strings.Repeat("1", 29)},
		{program: "/" + strings.Repeat("d/", 100) + "sh", want: "sh", ok: true},
		{program: "bashful"},
		{program: "shx"},
		{program: "xsh"},
		{program: "sh.py"},
		{program: "python-config"},
		{program: "Bash"},
		{program: ""},
		{program: "/"},
		{program: "3.12"},
		{program: "..."},
		{program: "/bin/bash/cat"},
	}
	for _, tt := range tests {
		got, ok := interpreter(tt.program)
		if got != tt.want || ok != tt.ok {
			t.Errorf("interpreter(%q) = %q, %t, want %q, %t", tt.program, got, ok, tt.want, tt.ok)
		}
	}
}
