/*
 * @file stdio_test.go
 * @brief Tests of the short names the text output gives to descriptors 0, 1 and 2.
 * @author Santiago Caicedo
 */

package console

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// device returns a character device with the given numbers.
func device(major, minor uint32) domain.Descriptor {
	return domain.Descriptor{Mode: 0o020620, Rdev: major<<20 | minor}
}

// socketOf returns a descriptor holding the given socket.
func socketOf(s domain.Socket) domain.Descriptor {
	return domain.Descriptor{Mode: 0o140777, Sock: s}
}

// inet returns an internet socket with the given ends; an empty one is not
// known.
func inet(family, sockType, protocol uint16, local, remote string) domain.Descriptor {
	s := domain.Socket{Family: family, Type: sockType, Protocol: protocol}
	if local != "" {
		s.Local = netip.MustParseAddrPort(local)
	}
	if remote != "" {
		s.Remote = netip.MustParseAddrPort(remote)
	}
	return socketOf(s)
}

func TestDescriptorNames(t *testing.T) {
	const tcp, udp = uint16(6), uint16(17)
	tests := []struct {
		name string
		d    domain.Descriptor
		want string
	}{
		{name: "closed", want: "-"},
		{name: "regular file", d: domain.Descriptor{Mode: 0o100644}, want: "file"},
		{name: "directory", d: domain.Descriptor{Mode: 0o040755}, want: "dir"},
		{name: "symbolic link", d: domain.Descriptor{Mode: 0o120777}, want: "link"},
		{name: "block device", d: domain.Descriptor{Mode: 0o060660, Rdev: 8<<20 | 1}, want: "blk(8:1)"},
		{name: "null", d: device(1, 3), want: "null"},
		{name: "another memory device", d: device(1, 5), want: "chr(1:5)"},
		{name: "first pseudo-terminal", d: device(136, 0), want: "pts/0"},
		{name: "pseudo-terminal with a large minor", d: device(136, 300), want: "pts/300"},
		{name: "pseudo-terminal of the second major", d: device(137, 2), want: "pts/1048578"},
		{name: "pseudo-terminal of the last major", d: device(143, 0), want: "pts/7340032"},
		{name: "past the pseudo-terminals", d: device(144, 0), want: "chr(144:0)"},
		{name: "controlling terminal", d: device(5, 0), want: "tty"},
		{name: "console", d: device(5, 1), want: "console"},
		{name: "pseudo-terminal multiplexer", d: device(5, 2), want: "ptmx"},
		{name: "another device of that major", d: device(5, 3), want: "chr(5:3)"},
		{name: "virtual terminal", d: device(4, 1), want: "tty1"},
		{name: "last virtual terminal", d: device(4, 63), want: "tty63"},
		{name: "first serial line", d: device(4, 64), want: "ttyS0"},
		{name: "serial line", d: device(4, 66), want: "ttyS2"},
		{name: "another character device", d: device(10, 200), want: "chr(10:200)"},
		{name: "anonymous pipe", d: domain.Descriptor{Mode: 0o010600, FSMagic: pipefsMagic}, want: "pipe"},
		{name: "named pipe", d: domain.Descriptor{Mode: 0o010600, FSMagic: 0xef53}, want: "fifo"},
		{name: "local socket", d: socketOf(domain.Socket{Family: domain.AFUnix, Type: domain.SockStream}), want: "unix"},
		{name: "netlink socket", d: socketOf(domain.Socket{Family: domain.AFNetlink}), want: "netlink"},
		{name: "packet socket", d: socketOf(domain.Socket{Family: domain.AFPacket}), want: "packet"},
		{name: "socket of another family", d: socketOf(domain.Socket{Family: 40}), want: "sock(40)"},
		{name: "socket nothing is known of", d: socketOf(domain.Socket{}), want: "sock(0)"},
		{
			name: "connected TCP",
			d:    inet(domain.AFInet, domain.SockStream, tcp, "10.0.0.5:51000", "192.0.2.1:4444"),
			want: "tcp:10.0.0.5:51000->192.0.2.1:4444",
		},
		{
			name: "connected MPTCP",
			d:    inet(domain.AFInet, domain.SockStream, 262, "10.0.0.5:51000", "192.0.2.1:4444"),
			want: "mptcp:10.0.0.5:51000->192.0.2.1:4444",
		},
		{
			name: "datagram that claims to be MPTCP",
			d:    inet(domain.AFInet, domain.SockDgram, 262, "10.0.0.5:51000", "192.0.2.1:4444"),
			want: "inet(2/262):10.0.0.5:51000->192.0.2.1:4444",
		},
		{
			name: "TCP that is not connected shows the local end",
			d:    inet(domain.AFInet, domain.SockStream, tcp, "0.0.0.0:8080", "0.0.0.0:0"),
			want: "tcp:0.0.0.0:8080",
		},
		{
			name: "IPv6 ends are bracketed",
			d:    inet(domain.AFInet6, domain.SockStream, tcp, "[2001:db8::1]:22", "[::1]:50000"),
			want: "tcp:[2001:db8::1]:22->[::1]:50000",
		},
		{
			name: "UDP",
			d:    inet(domain.AFInet, domain.SockDgram, udp, "10.0.0.5:40000", "10.0.0.1:53"),
			want: "udp:10.0.0.5:40000->10.0.0.1:53",
		},
		{
			name: "another internet socket",
			d:    inet(domain.AFInet, 3, 1, "10.0.0.5:0", "0.0.0.0:0"),
			want: "inet(3/1):10.0.0.5:0",
		},
		{
			name: "stream that is not TCP",
			d:    inet(domain.AFInet, domain.SockStream, 132, "10.0.0.5:9", ""),
			want: "inet(1/132):10.0.0.5:9",
		},
		{name: "TCP without addresses", d: inet(domain.AFInet, domain.SockStream, tcp, "", ""), want: "tcp"},
		{name: "unnamed kind of file", d: domain.Descriptor{Mode: 0o600}, want: "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := descriptor(tt.d); got != tt.want {
				t.Errorf("descriptor(%+v) = %q, want %q", tt.d, got, tt.want)
			}
		})
	}
}

func TestEveryProcessLineNamesItsThreeDescriptors(t *testing.T) {
	stdioFDs := [domain.StdioFDs]domain.Descriptor{
		device(136, 2),
		{},
		inet(domain.AFInet, domain.SockStream, 6, "10.0.0.5:51000", "192.0.2.1:4444"),
	}
	const want = " stdio=[pts/2 - tcp:10.0.0.5:51000->192.0.2.1:4444]\n"

	exec := execEvent("sh", "/bin/sh", "sh")
	exec.Exec.Stdio = stdioFDs
	fork := forkEvent("sh")
	fork.Fork.Stdio = stdioFDs
	snapshot := snapshotEvent("sh", "/bin/sh")
	snapshot.Snapshot.Stdio = stdioFDs

	for _, ev := range []domain.Event{exec, fork, snapshot} {
		t.Run(ev.Kind.String(), func(t *testing.T) {
			var buf bytes.Buffer
			if err := NewWriter(&buf, testZone).Emit(ev); err != nil {
				t.Fatalf("Emit: %v", err)
			}
			if !strings.HasSuffix(buf.String(), want) {
				t.Errorf("line = %q, want it to end in %q", buf.String(), want)
			}
		})
	}
}

func TestAddressZonesNeverReachTheOutput(t *testing.T) {
	zoned := netip.AddrPortFrom(netip.MustParseAddr("fe80::1").WithZone("\x1b[2J\n"), 80)
	ev := forkEvent("sh")
	ev.Fork.Stdio[0] = socketOf(domain.Socket{
		Family: domain.AFInet6, Type: domain.SockStream, Protocol: 6, Local: zoned, Remote: zoned,
	})

	var buf bytes.Buffer
	if err := NewWriter(&buf, testZone).Emit(ev); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	body := strings.TrimSuffix(buf.String(), "\n")
	if want := " stdio=[tcp:[fe80::1]:80->[fe80::1]:80 - -]"; !strings.HasSuffix(body, want) {
		t.Errorf("line = %q, want it to end in %q", body, want)
	}
	if strings.ContainsFunc(body, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		t.Errorf("a control byte reached the output: %q", body)
	}
}
