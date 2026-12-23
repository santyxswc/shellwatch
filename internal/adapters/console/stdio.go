/*
 * @file stdio.go
 * @brief Short names for what a file descriptor refers to, for the text output.
 * @author Santiago Caicedo
 */

package console

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// pipefsMagic is the magic number of the filesystem of anonymous pipes. A
// FIFO anywhere else has a name in some directory.
const pipefsMagic = 0x50495045

// Protocol numbers of the internet families.
const (
	protoTCP = 6
	protoUDP = 17
	// protoMPTCP is Multipath TCP. A program asks for it by this number, and
	// some runtimes ask for it by default.
	protoMPTCP = 262
)

// Major numbers of the character devices that are named, from the kernel's
// list of devices.
const (
	majorMem     = 1
	majorTTY     = 4
	majorConsole = 5
	// The pseudo-terminals take eight majors, a million devices each.
	majorPTSFirst = 136
	majorPTSLast  = 143
)

// stdio names descriptors 0, 1 and 2 of a process. Every name is made of
// numbers the kernel reported, so nothing in it needs escaping.
func stdio(p *domain.Process) string {
	names := make([]string, len(p.Stdio))
	for fd, d := range p.Stdio {
		names[fd] = descriptor(d)
	}
	return "[" + strings.Join(names, " ") + "]"
}

// descriptor names what one descriptor refers to.
func descriptor(d domain.Descriptor) string {
	switch d.Type() {
	case domain.FileNone:
		return "-"
	case domain.FileRegular:
		return "file"
	case domain.FileDir:
		return "dir"
	case domain.FileLink:
		return "link"
	case domain.FileBlock:
		return fmt.Sprintf("blk(%d:%d)", d.Major(), d.Minor())
	case domain.FileChar:
		return charDevice(d.Major(), d.Minor())
	case domain.FilePipe:
		if d.FSMagic == pipefsMagic {
			return "pipe"
		}
		return "fifo"
	case domain.FileSocket:
		return socket(d.Sock)
	default:
		return "other"
	}
}

// charDevice names a character device: the terminals and /dev/null by what
// people call them, the rest by number.
func charDevice(major, minor uint32) string {
	switch {
	case major == majorMem && minor == 3:
		return "null"
	case major >= majorPTSFirst && major <= majorPTSLast:
		return fmt.Sprintf("pts/%d", (major-majorPTSFirst)<<20|minor)
	case major == majorConsole && minor == 0:
		return "tty"
	case major == majorConsole && minor == 1:
		return "console"
	case major == majorConsole && minor == 2:
		return "ptmx"
	case major == majorTTY && minor < 64:
		return fmt.Sprintf("tty%d", minor)
	case major == majorTTY:
		return fmt.Sprintf("ttyS%d", minor-64)
	default:
		return fmt.Sprintf("chr(%d:%d)", major, minor)
	}
}

// socket names a socket: for the internet families the protocol and the two
// ends, or only the local one when it is not connected.
func socket(s domain.Socket) string {
	switch s.Family {
	case domain.AFUnix:
		return "unix"
	case domain.AFNetlink:
		return "netlink"
	case domain.AFPacket:
		return "packet"
	case domain.AFInet, domain.AFInet6:
	default:
		return fmt.Sprintf("sock(%d)", s.Family)
	}

	var name string
	switch {
	case s.Type == domain.SockStream && s.Protocol == protoTCP:
		name = "tcp"
	case s.Type == domain.SockDgram && s.Protocol == protoUDP:
		name = "udp"
	case s.Type == domain.SockStream && s.Protocol == protoMPTCP:
		name = "mptcp"
	default:
		name = fmt.Sprintf("inet(%d/%d)", s.Type, s.Protocol)
	}
	if !s.Local.IsValid() {
		return name
	}
	name += ":" + end(s.Local)
	if s.Remote.IsValid() && s.Remote.Port() != 0 {
		name += "->" + end(s.Remote)
	}
	return name
}

// end writes one end of a socket. A zone is dropped: it is free text, and no
// address the kernel reports has one.
func end(e netip.AddrPort) string {
	return netip.AddrPortFrom(e.Addr().WithZone(""), e.Port()).String()
}
