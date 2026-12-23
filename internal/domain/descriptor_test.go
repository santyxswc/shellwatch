/*
 * @file descriptor_test.go
 * @brief Tests of what a descriptor says about the kind of file, the device and the socket behind it.
 * @author Santiago Caicedo
 */

package domain

import (
	"net/netip"
	"testing"
)

func TestDescriptorTypeFollowsTheTypeBitsOfTheMode(t *testing.T) {
	tests := []struct {
		name string
		mode uint32
		want FileType
		open bool
	}{
		{name: "closed", mode: 0, want: FileNone},
		{name: "FIFO", mode: 0o010600, want: FilePipe, open: true},
		{name: "character device", mode: 0o020620, want: FileChar, open: true},
		{name: "directory", mode: 0o040755, want: FileDir, open: true},
		{name: "block device", mode: 0o060660, want: FileBlock, open: true},
		{name: "regular file", mode: 0o100644, want: FileRegular, open: true},
		{name: "symbolic link", mode: 0o120777, want: FileLink, open: true},
		{name: "socket", mode: 0o140777, want: FileSocket, open: true},
		{name: "set-id and sticky bits do not change the type", mode: 0o107777, want: FileRegular, open: true},
		{name: "bits above the type are ignored", mode: 0xffff0000 | 0o040000, want: FileDir, open: true},
		{name: "permissions without a type", mode: 0o600, want: FileOther, open: true},
		{name: "type no file has", mode: 0o030000, want: FileOther, open: true},
		{name: "all type bits", mode: 0o170000, want: FileOther, open: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Descriptor{Mode: tt.mode}
			if got := d.Type(); got != tt.want {
				t.Errorf("Type() of mode %#o = %d, want %d", tt.mode, got, tt.want)
			}
			if got := d.Open(); got != tt.open {
				t.Errorf("Open() of mode %#o = %t, want %t", tt.mode, got, tt.open)
			}
		})
	}
}

func TestDescriptorSplitsTheDeviceNumber(t *testing.T) {
	tests := []struct {
		name         string
		rdev         uint32
		major, minor uint32
	}{
		{name: "no device"},
		{name: "null", rdev: 1<<20 | 3, major: 1, minor: 3},
		{name: "first pseudo-terminal", rdev: 136 << 20, major: 136},
		{name: "pseudo-terminal with a minor above 255", rdev: 136<<20 | 300, major: 136, minor: 300},
		{name: "largest minor", rdev: 136<<20 | (1<<20 - 1), major: 136, minor: 1<<20 - 1},
		{name: "largest numbers", rdev: ^uint32(0), major: 1<<12 - 1, minor: 1<<20 - 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Descriptor{Rdev: tt.rdev}
			if major, minor := d.Major(), d.Minor(); major != tt.major || minor != tt.minor {
				t.Errorf("device %#x = %d:%d, want %d:%d", tt.rdev, major, minor, tt.major, tt.minor)
			}
		})
	}
}

func TestSocketSaysWhetherItIsThereAndWhetherItIsAnInternetOne(t *testing.T) {
	tests := []struct {
		name     string
		socket   Socket
		zero     bool
		internet bool
	}{
		{name: "no socket", zero: true},
		{name: "IPv4", socket: Socket{Family: AFInet}, internet: true},
		{name: "IPv6", socket: Socket{Family: AFInet6}, internet: true},
		{name: "local", socket: Socket{Family: AFUnix, Type: SockStream}},
		{name: "netlink", socket: Socket{Family: AFNetlink, Type: SockDgram}},
		{name: "packet", socket: Socket{Family: AFPacket}},
		{name: "only a state", socket: Socket{State: 1}},
		{name: "only an address", socket: Socket{Local: netip.MustParseAddrPort("127.0.0.1:80")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.socket.IsZero(); got != tt.zero {
				t.Errorf("IsZero() = %t, want %t", got, tt.zero)
			}
			if got := tt.socket.Internet(); got != tt.internet {
				t.Errorf("Internet() = %t, want %t", got, tt.internet)
			}
		})
	}
}
