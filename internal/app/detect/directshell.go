/*
 * @file directshell.go
 * @brief R1: a program whose standard descriptors are a network socket.
 * @author Santiago Caicedo
 */

package detect

import (
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Protocol numbers of the internet families.
const (
	protoTCP = 6
	protoUDP = 17
	// protoMPTCP is Multipath TCP. A program asks for it by this number, and
	// some runtimes ask for it by default.
	protoMPTCP = 262
)

// conduit reports whether a descriptor is something commands or their output
// can travel through to another machine: a socket of an internet family that
// is not waiting for connections.
//
// A socket that is not connected yet counts. Another process that holds the
// same socket can connect it a moment after this one was looked at, and a
// datagram socket receives from anyone once it is bound.
//
// A datagram socket on a loopback address with no remote end does not count: it
// cannot reach another machine. Docker has one for every container on a network
// with names, to answer their DNS queries, and Docker is also who holds the
// pipes of docker exec.
//
// A listening socket does not count. Nothing is read from it, and a server
// that inherits the socket it accepts on as descriptor 0 is the old and common
// convention of inetd and FastCGI. A socket of the machine itself (AF_UNIX)
// does not count either: the standard output of most services is one, to the
// journal.
func conduit(d domain.Descriptor) bool {
	return d.Type() == domain.FileSocket && d.Sock.Internet() && !d.Sock.Listening() && !d.Sock.LocalOnly()
}

// finding is what a rule saw about one process at one instant.
type finding struct {
	rule     Rule
	severity Severity
	reasons  []string
	peer     netip.AddrPort
	// relays are the processes between the subject and the network, for a
	// rule that finds the connection in another process.
	relays []Relay
	// refused says that the finding is about an execution that the kernel
	// side did not let happen.
	refused bool
	// asker is the program that asked for the execution, for a rule that is
	// about the file that was executed.
	asker *proctable.Image
}

// directShell checks R1 on the descriptors a process had at the instant of an
// event. program is the path or the name of what the process runs, when known.
//
// The check reads the table of open files, not how it came to be: dup2, dup3,
// fcntl and a descriptor inherited or received from another process all end in
// the same state. The name of the program does not decide either, since a copy
// of a shell under another name is still a shell. It only makes the alert more
// urgent.
//
// Reading from the network and answering to it is the whole shape of a remote
// shell: high. Reading alone is a shell that works blind: medium. Writing
// alone is more often a program sending its output somewhere: low. A shell or
// a script interpreter that reads from the network is one step worse.
func directShell(p *domain.Process, program string) (finding, bool) {
	if p.KernelThread {
		return finding{}, false
	}
	in := conduit(p.Stdio[0])
	out, outFD := conduit(p.Stdio[1]), 1
	if !out {
		out, outFD = conduit(p.Stdio[2]), 2
	}
	if !in && !out {
		return finding{}, false
	}

	f := finding{rule: DirectShell}
	input, output := p.Stdio[0].Sock, p.Stdio[outFD].Sock
	switch {
	case in && out && p.Stdio[0].File == p.Stdio[outFD].File:
		f.severity, f.peer = SeverityHigh, peer(input)
		f.reasons = append(f.reasons, "standard input and "+stdName(outFD)+" are "+describe(input))
	case in && out:
		// Two sockets: each is described, and the peer is the one commands
		// come from when it is known.
		f.severity, f.peer = SeverityHigh, peer(input)
		if !f.peer.IsValid() {
			f.peer = peer(output)
		}
		f.reasons = append(f.reasons, "standard input is "+describe(input)+" and standard "+stdName(outFD)+" is "+describe(output))
	case in:
		f.severity, f.peer = SeverityMedium, peer(input)
		f.reasons = append(f.reasons, "standard input is "+describe(input))
	default:
		f.severity, f.peer = SeverityLow, peer(output)
		f.reasons = append(f.reasons, "standard "+stdName(outFD)+" is "+describe(output))
	}

	if name, ok := interpreter(program); ok && in {
		f.severity++
		f.reasons = append(f.reasons, namedLikeAShell+name)
	}
	return f, true
}

// The reason that the name of a program adds to a finding, and the one it is
// when the program is not what the process runs but what it asked to run.
const (
	namedLikeAShell = "the program is named like a shell or a script interpreter: "
	askedForAShell  = "the program it asked to run is named like a shell or a script interpreter: "
)

// The last reason of a finding that comes from an execution that was refused.
const executionRefused = "the execution was refused"

// refusedShell checks R1 on a process that asked for an execution and was
// refused. The kernel side refuses only what this same rule calls critical, so
// the finding says what the rule says and adds that it was refused.
//
// The rule is checked with the name that made the kernel side refuse: that of
// the file the process asked for, when it is a shell, and otherwise that of the
// program that asked. The descriptors are those of the process, which the
// program it asked for would have started with.
//
// The second result is false when the rule finds nothing in what the kernel
// side refused. The two sides read the same descriptors by the same rule, so
// that is not expected, and the refusal is then told for what it is.
func refusedShell(r *domain.Refused) (finding, bool) {
	program := r.Asker
	if r.ByFile {
		program = r.Name
	}
	f, ok := directShell(&r.Process, program)
	if !ok {
		f = finding{rule: DirectShell, severity: SeverityHigh}
	}
	if r.ByFile {
		for i, reason := range f.reasons {
			if name, cut := strings.CutPrefix(reason, namedLikeAShell); cut {
				f.reasons[i] = askedForAShell + name
			}
		}
	}
	f.reasons = append(f.reasons, executionRefused)
	f.refused = true
	return f, ok
}

// peer returns the remote end of a socket without its zone, or the zero value
// when the socket is not connected.
func peer(s domain.Socket) netip.AddrPort {
	if !s.Connected() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(s.Remote.Addr().WithZone(""), s.Remote.Port())
}

// stdName names descriptor 1 or 2.
func stdName(fd int) string {
	if fd == 2 {
		return "error"
	}
	return "output"
}

// describe says what a socket is in words. Everything in it comes from numbers
// the kernel reported; a zone, which is free text, is dropped from an address.
func describe(s domain.Socket) string {
	name := "a network socket"
	switch {
	case s.Type == domain.SockStream && s.Protocol == protoTCP:
		name = "a TCP socket"
	case s.Type == domain.SockDgram && s.Protocol == protoUDP:
		name = "a UDP socket"
	case s.Type == domain.SockStream && s.Protocol == protoMPTCP:
		name = "an MPTCP socket"
	}
	switch {
	case s.Connected():
		return fmt.Sprintf("%s connected to %s port %d", name, s.Remote.Addr().WithZone(""), s.Remote.Port())
	case s.Local.IsValid() && s.Local.Port() != 0:
		return fmt.Sprintf("%s bound to port %d and not connected", name, s.Local.Port())
	default:
		return name + " that is not connected"
	}
}

// shells are the names of programs whose job is to run what they are told.
var shells = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "hush": true, "zsh": true, "ksh": true, "mksh": true,
	"csh": true, "tcsh": true, "fish": true, "busybox": true, "pwsh": true,
	"python": true, "perl": true, "ruby": true, "php": true, "node": true, "nodejs": true,
	"lua": true, "tclsh": true, "awk": true, "gawk": true,
}

// NamedShells returns the names that by themselves say a program is a shell or
// a script interpreter, in alphabetical order. It is the list that the kernel
// side is given when the sensor is started to refuse.
//
// The BusyBox binary is not in it. Which program that file is depends on its
// arguments, see applet, and the point where an execution is refused has no
// arguments to read.
func NamedShells() []string {
	names := make([]string, 0, len(shells))
	for name := range shells {
		if name != multicall {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// maxNameShown bounds the name of a program inside a reason.
const maxNameShown = 32

// whatRuns returns what to take as the program of a process that was seen to
// start: the name of the file that runs, when that is the name of a shell or
// an interpreter, and otherwise the path the process was started by.
//
// The path is what the caller wrote. A symbolic link called worker that leads
// to bash runs bash, and a script runs its interpreter: the name of the file
// says so and the path does not. The path is still read when the file has a
// name that is not known, because a distribution may ship awk as a link to a
// program with a name of its own.
func whatRuns(image, filename string) string {
	if _, ok := interpreter(image); ok {
		return image
	}
	return filename
}

// multicall is the name of the BusyBox binary, one file that is many programs.
const multicall = "busybox"

// applet returns the program that a BusyBox binary was asked to be, with the
// arguments that program starts with. Any other program is returned as it is.
//
// One file is a shell, a grep and an nc, and which one it is this time is the
// name it was called by, as when /bin/sh is a link to it, or else its first
// argument, as in busybox sh. The name it was called by is the first of its
// arguments. Whoever starts the process chooses that, and it is also what the
// binary reads to decide what to be, so a forged name runs the program it
// names. When the arguments are not known the program stays busybox, which
// may be a shell.
func applet(program string, args []string) (string, []string) {
	name, ok := interpreter(program)
	if !ok || strings.TrimRight(name, versionChars) != multicall || len(args) == 0 {
		return program, args
	}
	if called := strings.TrimPrefix(path.Base(args[0]), "-"); strings.TrimRight(called, versionChars) != multicall {
		return called, args
	}
	if len(args) < 2 {
		return program, args
	}
	return args[1], args[1:]
}

// versionChars are what a version at the end of the name of a program is
// made of.
const versionChars = "0123456789."

// interpreter reports whether a program is named like a shell or a script
// interpreter, and under which name. A version at the end of the name is
// ignored, so python3.12 and php8.3 are recognised.
//
// This is a hint and nothing more: the name is chosen by whoever starts the
// program. It raises the severity of what the descriptors already showed; it
// never decides whether there is an alert. The name returned is one of a fixed
// list followed by digits and dots, so it is safe to show.
func interpreter(program string) (string, bool) {
	if program == "" {
		return "", false
	}
	name := path.Base(program)
	if len(name) > maxNameShown {
		return "", false
	}
	if base := strings.TrimRight(name, versionChars); shells[base] {
		return name, true
	}
	return "", false
}

// RunsCommands reports whether a program is named like a shell or a script
// interpreter. It is the same hint that the rules take.
func RunsCommands(program string) bool {
	_, ok := interpreter(program)
	return ok
}
