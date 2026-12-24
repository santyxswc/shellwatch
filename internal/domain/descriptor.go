/*
 * @file descriptor.go
 * @brief What a file descriptor of a process refers to: the kind of file and, for a socket, its two ends.
 * @author Santiago Caicedo
 */

package domain

import (
	"fmt"
	"net/netip"
)

// StdioFDs is the number of descriptors reported with every process: standard
// input, output and error.
const StdioFDs = 3

// File type bits of an inode mode, as stat reports them.
const (
	modeTypeMask = 0o170000
	modeFIFO     = 0o010000
	modeChar     = 0o020000
	modeDir      = 0o040000
	modeBlock    = 0o060000
	modeRegular  = 0o100000
	modeLink     = 0o120000
	modeSocket   = 0o140000
)

// Address families of a socket, as the kernel numbers them.
const (
	AFUnix    = 1
	AFInet    = 2
	AFInet6   = 10
	AFNetlink = 16
	AFPacket  = 17
)

// Socket types, as the kernel numbers them.
const (
	SockStream = 1
	SockDgram  = 2
)

// FileType is the kind of file behind a descriptor.
type FileType uint8

// Kinds of file.
const (
	// FileNone is a descriptor that is closed.
	FileNone FileType = iota
	FileRegular
	FileDir
	// FileChar is a character device: a terminal, /dev/null.
	FileChar
	FileBlock
	// FilePipe is a pipe or a FIFO.
	FilePipe
	FileSocket
	FileLink
	// FileOther is anything the mode does not name.
	FileOther
)

// fileTypeNames are the names of the kinds of file.
var fileTypeNames = [...]string{
	FileNone:    "closed",
	FileRegular: "file",
	FileDir:     "directory",
	FileChar:    "character_device",
	FileBlock:   "block_device",
	FilePipe:    "pipe",
	FileSocket:  "socket",
	FileLink:    "symbolic_link",
	FileOther:   "other",
}

// String returns the name of the kind of file.
func (t FileType) String() string {
	if int(t) < len(fileTypeNames) {
		return fileTypeNames[t]
	}
	return fmt.Sprintf("file_type(%d)", uint8(t))
}

// Descriptor is what a file descriptor of a process referred to at the instant
// of an event. The zero value is a closed descriptor.
//
// It says what is there, not how it got there: a descriptor reads the same
// whether it was duplicated, inherited or received from another process.
type Descriptor struct {
	// File identifies the inode behind the descriptor. Two descriptors with
	// the same File are the same pipe, the same socket or the same file.
	File FileID
	// Mode holds the type and permission bits of the inode. It is zero only
	// for a closed descriptor.
	Mode uint32
	// Rdev says which device a character or block device is, in the kernel's
	// encoding: major<<20 | minor.
	Rdev uint32
	// FSMagic is the magic number of the filesystem the inode lives in. It
	// tells a pipe from a FIFO with a name, and a pseudo-terminal from another
	// device.
	FSMagic uint32
	// Flags are the flags the file was opened with, access mode included.
	Flags uint32
	// Sock describes the socket, when the descriptor is one.
	Sock Socket
}

// Open reports whether the descriptor refers to anything.
func (d Descriptor) Open() bool {
	return d.Mode != 0
}

// Type returns the kind of file behind the descriptor.
func (d Descriptor) Type() FileType {
	if !d.Open() {
		return FileNone
	}
	switch d.Mode & modeTypeMask {
	case modeRegular:
		return FileRegular
	case modeDir:
		return FileDir
	case modeChar:
		return FileChar
	case modeBlock:
		return FileBlock
	case modeFIFO:
		return FilePipe
	case modeSocket:
		return FileSocket
	case modeLink:
		return FileLink
	default:
		return FileOther
	}
}

// Major returns the major number of the device in Rdev.
func (d Descriptor) Major() uint32 {
	return d.Rdev >> 20
}

// Minor returns the minor number of the device in Rdev.
func (d Descriptor) Minor() uint32 {
	return d.Rdev & (1<<20 - 1)
}

// Socket is the socket behind a descriptor. The zero value means there is
// none.
type Socket struct {
	// Family, Type and Protocol are the three numbers a socket is created
	// with: AF_INET, SOCK_STREAM, IPPROTO_TCP. Protocol is known only for the
	// internet families.
	Family   uint16
	Type     uint16
	Protocol uint16
	// State is the state of the connection, numbered as the kernel numbers
	// the states of TCP.
	State uint8
	// Local and Remote are the two ends, for the internet families. Remote has
	// port zero when the socket is not connected.
	Local  netip.AddrPort
	Remote netip.AddrPort
}

// IsZero reports whether there is no socket.
func (s Socket) IsZero() bool {
	return s == Socket{}
}

// Internet reports whether the socket belongs to one of the internet families,
// the ones that can reach another machine.
func (s Socket) Internet() bool {
	return s.Family == AFInet || s.Family == AFInet6
}

// stateListen is the state of a socket that waits for connections, TCP_LISTEN.
// The other protocols that can listen use the same number.
const stateListen = 10

// Listening reports whether the socket waits for connections. Nothing can be
// read from or written to such a socket: what arrives on it are new sockets.
func (s Socket) Listening() bool {
	return s.State == stateListen
}

// Connected reports whether the socket has a remote end.
func (s Socket) Connected() bool {
	return s.Remote.IsValid() && s.Remote.Port() != 0
}

// LocalOnly reports whether the socket can only talk to
// this machine: it receives datagrams on a loopback address and has no remote
// end. The kernel does not let anything from outside reach such an address, nor
// send from it to another machine.
func (s Socket) LocalOnly() bool {
	return s.Type == SockDgram && !s.Connected() && s.Local.Addr().Unmap().IsLoopback()
}
