/*
 * @file relayedshell.go
 * @brief R2: a shell that reads its commands from a pipe or a terminal whose other end leads to the network.
 * @author Santiago Caicedo
 */

package detect

import (
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Major numbers of the terminal side of a pseudo-terminal: the first one the
// kernel gives to UNIX 98 terminals, and the seven that follow it.
const (
	ptsMajorFirst = 136
	ptsMajorLast  = 143
)

// passage reports whether a descriptor is something a program can be driven
// through from inside the machine: a pipe or a FIFO, a socket of the machine
// itself, or the terminal side of a pseudo-terminal. Each has another end, and
// what matters is who holds it.
func passage(d domain.Descriptor) bool {
	switch d.Type() {
	case domain.FilePipe:
		return true
	case domain.FileSocket:
		return d.Sock.Family == domain.AFUnix
	case domain.FileChar:
		return d.Major() >= ptsMajorFirst && d.Major() <= ptsMajorLast
	default:
		return false
	}
}

// passageName says what a passage is in words.
func passageName(d domain.Descriptor) string {
	switch d.Type() {
	case domain.FilePipe:
		return "a pipe"
	case domain.FileSocket:
		return "a socket of the machine itself"
	default:
		return "a pseudo-terminal"
	}
}

// syntax says how the command line of a family of interpreters tells where
// the program to run comes from.
type syntax struct {
	// program holds the letters of the short options that say where the
	// program is, as in sh -c and perl -e. With one of them nothing is read
	// from standard input as a program.
	program string
	// value holds the letters of the short options that take a value, which
	// is the rest of the argument or the next one.
	value string
	// attached holds the letters of the short options whose value, if they
	// have one, is the rest of the argument and never the next one, as the
	// module in perl -MPOSIX.
	attached string
	// long and longValue are the same two lists for options written in full.
	long      []string
	longValue []string
	// shell is set for the shells: -s makes standard input the program even
	// when operands follow, and a lone dash ends the options.
	shell bool
	// never is set for a family that does not take its program from standard
	// input however it is started.
	never bool
}

// shellSyntax is the command line of the shells of the Bourne family.
var shellSyntax = syntax{program: "c", value: "oO", longValue: []string{"--rcfile", "--init-file"}, shell: true}

// nodeSyntax is the command line of node.
var nodeSyntax = syntax{
	program: "ep", value: "r", long: []string{"--eval", "--print"},
	longValue: []string{"--require", "--import", "--loader", "--experimental-loader"},
}

// syntaxes maps the name of an interpreter, without its version, to its
// command line.
var syntaxes = map[string]syntax{
	"sh": shellSyntax, "bash": shellSyntax, "dash": shellSyntax, "ash": shellSyntax,
	"zsh": shellSyntax, "ksh": shellSyntax, "mksh": shellSyntax,
	"csh":  {program: "c", shell: true},
	"tcsh": {program: "c", shell: true},
	"fish": {
		program: "c", value: "CdDfop", long: []string{"--command"},
		longValue: []string{"--init-command", "--features", "--debug", "--debug-output", "--debug-stack-frames", "--profile", "--profile-startup"},
	},
	"python": {program: "cm", value: "WXQ", longValue: []string{"--check-hash-based-pycs"}},
	// In perl -l and -0 take digits only, which are read here as options
	// that mean nothing: perl -lne is -l -n -e.
	"perl": {program: "eE", value: "I", attached: "MmixFCdDV"},
	"ruby": {program: "e", value: "CEIr", attached: "FiKTWx"},
	// php -S serves pages and -F and -f name a file: none reads a program
	// from standard input.
	"php":    {program: "rBREfFS", value: "cdzt"},
	"node":   nodeSyntax,
	"nodejs": nodeSyntax,
	"lua":    {program: "e", value: "l"},
	"tclsh":  {},
	"awk":    {never: true},
	"gawk":   {never: true},
}

// stdinNames are the paths that name the standard input of the process that
// opens them. An interpreter given one as its script reads from there.
var stdinNames = []string{"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}

// appletShells are the shells a BusyBox binary can be asked to be.
var appletShells = []string{"sh", "ash", "hush"}

// readsStdin reports whether an interpreter started with these arguments takes
// what it runs from its standard input: no command on the command line and no
// script to open. name is the name of the interpreter without its version, and
// args its argument vector, the first being the name it was called by.
//
// The arguments are chosen by whoever starts the program, so this is a
// reading of intent and not a fact: sh -c 'exec sh' says one thing here and
// another in the execution that follows. Arguments that are missing are read
// as none.
func readsStdin(name string, args []string) bool {
	if name == "busybox" {
		// The applet is the name the binary was called by, as when /bin/sh
		// is a link to it, or else the first argument, as in busybox sh.
		if len(args) > 0 && slices.Contains(appletShells, strings.TrimPrefix(path.Base(args[0]), "-")) {
			return readsStdin("sh", args)
		}
		if len(args) < 2 || !slices.Contains(appletShells, args[1]) {
			return false
		}
		return readsStdin("sh", args[1:])
	}
	if name == "pwsh" {
		// Its options are whole words in any case. Started with none it
		// reads commands; anything else is left alone.
		return len(args) <= 1
	}
	syn, known := syntaxes[name]
	if !known || syn.never {
		return false
	}

	forced := false
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return forced || i+1 >= len(args) || slices.Contains(stdinNames, args[i+1])
		case arg == "-":
			if !syn.shell {
				// The script is standard input, said in so many words.
				return true
			}
			return forced || i+1 >= len(args) || slices.Contains(stdinNames, args[i+1])
		case strings.HasPrefix(arg, "--"):
			option, _, attached := strings.Cut(arg, "=")
			if slices.Contains(syn.long, option) {
				return false
			}
			if slices.Contains(syn.longValue, option) && !attached {
				i++
			}
		case len(arg) > 1 && (arg[0] == '-' || (syn.shell && arg[0] == '+')):
			for j := 1; j < len(arg); j++ {
				letter := arg[j]
				if strings.IndexByte(syn.program, letter) >= 0 {
					return false
				}
				if syn.shell && letter == 's' {
					forced = true
				}
				if strings.IndexByte(syn.attached, letter) >= 0 {
					break
				}
				if strings.IndexByte(syn.value, letter) >= 0 {
					if j == len(arg)-1 {
						i++
					}
					break
				}
			}
		default:
			// The first operand is the script, unless standard input was
			// asked for or the script is standard input under another name.
			return forced || slices.Contains(stdinNames, arg)
		}
	}
	return true
}

// reader reports whether a process is a shell or a script interpreter that
// takes what it runs from a passage: its standard input is one, and so is its
// standard output or error. program is the path or the name of what it runs
// and args its arguments.
//
// Such a process is not an alert. Every terminal has one. It is a process
// worth asking about: who holds the other end.
func reader(p *domain.Process, program string, args []string) bool {
	if p.KernelThread || !passage(p.Stdio[0]) || (!passage(p.Stdio[1]) && !passage(p.Stdio[2])) {
		return false
	}
	name, ok := interpreter(program)
	if !ok {
		return false
	}
	return readsStdin(strings.TrimRight(name, "0123456789."), args)
}

// side is one of the two directions of a process: what it reads, and what it
// writes.
type side uint8

// The two sides.
const (
	input side = iota
	output
)

// sight is what the answers of one inquiry said about who holds what. It is
// true of one instant and is thrown away when the inquiry ends.
type sight struct {
	byFile map[domain.FileID][]domain.Holding
	byPeer map[domain.FileID][]domain.Holding
	byProc map[domain.ProcKey][]domain.Holding
	// files and procs are what was asked about so far. Something that was
	// asked about and is not here is known not to be held.
	files map[domain.FileID]bool
	procs map[domain.ProcKey]bool
}

// newSight returns a sight that knows nothing yet.
func newSight() *sight {
	return &sight{
		byFile: make(map[domain.FileID][]domain.Holding),
		byPeer: make(map[domain.FileID][]domain.Holding),
		byProc: make(map[domain.ProcKey][]domain.Holding),
		files:  make(map[domain.FileID]bool),
		procs:  make(map[domain.ProcKey]bool),
	}
}

// add takes in one answer. An open file that an earlier answer already
// brought is not counted twice.
func (s *sight) add(h *domain.Holdings) {
	for _, f := range h.Files {
		s.files[f] = true
	}
	for _, p := range h.Procs {
		s.procs[p] = true
	}
	for i := range h.Held {
		one := h.Held[i]
		known := slices.ContainsFunc(s.byProc[one.Proc], func(have domain.Holding) bool { return have.FD == one.FD })
		if known {
			continue
		}
		s.byProc[one.Proc] = append(s.byProc[one.Proc], one)
		s.byFile[one.File] = append(s.byFile[one.File], one)
		if !one.Peer.IsZero() {
			s.byPeer[one.Peer] = append(s.byPeer[one.Peer], one)
		}
	}
}

// asked reports whether a process was asked about. The kernel is asked by pid
// and answers with the whole identity, so a process counts as asked about
// under either.
func (s *sight) asked(p domain.ProcKey) bool {
	return s.procs[p] || s.procs[domain.ProcKey{PID: p.PID}]
}

// ends returns the open files at the other end of a passage that processes
// other than self hold. For a pipe the other end is the same file opened the
// other way round: the writers when sd is input, the readers when it is
// output. For a socket and for a terminal it is the file tied to it.
func (s *sight) ends(d domain.Descriptor, self domain.ProcKey, sd side) []domain.Holding {
	var out []domain.Holding
	if d.Type() == domain.FilePipe {
		for _, h := range s.byFile[d.File] {
			if h.Proc != self && ((sd == input && h.Writes()) || (sd == output && h.Reads())) {
				out = append(out, h)
			}
		}
		return out
	}
	for _, h := range s.byPeer[d.File] {
		if h.Proc != self {
			out = append(out, h)
		}
	}
	return out
}

// connection returns a network socket a process holds through which data can
// reach another machine, and whether it holds one. A socket with a remote end
// is preferred, and among equals the one with the lowest number.
func (s *sight) connection(p domain.ProcKey) (domain.Socket, bool) {
	var best domain.Holding
	found := false
	for _, h := range s.byProc[p] {
		if !conduit(h.Descriptor) {
			continue
		}
		better := !found ||
			(h.Sock.Connected() && !best.Sock.Connected()) ||
			(h.Sock.Connected() == best.Sock.Connected() && h.FD < best.FD)
		if better {
			best, found = h, true
		}
	}
	return best.Sock, found
}

// relay is a process with a network connection that one side of a suspect
// leads to.
type relay struct {
	proc domain.ProcKey
	// via is the process that passes the data on between the suspect and the
	// relay, when the relay does not hold the other end itself.
	via  domain.ProcKey
	sock domain.Socket
}

// through calls visit for every pipe of a process that is not the one given
// and that data can go on through in the direction of a side: one it reads
// from when the side is input, one it writes to when it is output.
func (s *sight) through(p domain.ProcKey, not domain.FileID, sd side, visit func(domain.Holding)) {
	for _, h := range s.byProc[p] {
		if h.Type() != domain.FilePipe || h.File == not {
			continue
		}
		if (sd == input && h.Reads()) || (sd == output && h.Writes()) {
			visit(h)
		}
	}
}

// relays returns the processes with a network connection that one side of a
// process leads to: those that hold the other end of its standard input, or
// of its standard output and error, and those one step further when what
// holds the other end of a pipe is a program that only passes data on, as cat
// does between a FIFO and a pipe.
//
// The step further is taken through pipes only. Whoever holds the master of a
// terminal, or the other end of a socket, is a program with a life of its own,
// and what else it talks to says nothing about the shell.
func (s *sight) relays(p *domain.Process, sd side) []relay {
	fds := []int{0}
	if sd == output {
		fds = []int{1, 2}
	}
	var out []relay
	add := func(r relay) {
		if !slices.ContainsFunc(out, func(have relay) bool { return have.proc == r.proc }) {
			out = append(out, r)
		}
	}
	for _, fd := range fds {
		d := p.Stdio[fd]
		if !passage(d) {
			continue
		}
		for _, h := range s.ends(d, p.Key, sd) {
			if sock, ok := s.connection(h.Proc); ok {
				add(relay{proc: h.Proc, sock: sock})
				continue
			}
			if d.Type() != domain.FilePipe {
				continue
			}
			s.through(h.Proc, d.File, sd, func(pipe domain.Holding) {
				for _, far := range s.ends(pipe.Descriptor, h.Proc, sd) {
					if far.Proc == p.Key {
						continue
					}
					if sock, ok := s.connection(far.Proc); ok {
						add(relay{proc: far.Proc, via: h.Proc, sock: sock})
					}
				}
			})
		}
	}
	return out
}

// wants returns what has to be asked next to know where the two sides of a
// process lead: files whose holders are not known yet and processes whose
// open files are not. Nothing is returned once everything was asked.
func (s *sight) wants(p *domain.Process) (files []domain.FileID, procs []domain.ProcKey) {
	for fd, d := range p.Stdio {
		if !passage(d) {
			continue
		}
		if !s.files[d.File] {
			files = append(files, d.File)
			continue
		}
		sd := output
		if fd == 0 {
			sd = input
		}
		for _, h := range s.ends(d, p.Key, sd) {
			if !s.asked(h.Proc) {
				procs = append(procs, h.Proc)
				continue
			}
			if _, ok := s.connection(h.Proc); ok || d.Type() != domain.FilePipe {
				continue
			}
			s.through(h.Proc, d.File, sd, func(pipe domain.Holding) {
				if !s.files[pipe.File] {
					files = append(files, pipe.File)
					return
				}
				for _, far := range s.ends(pipe.Descriptor, h.Proc, sd) {
					if far.Proc != p.Key && !s.asked(far.Proc) {
						procs = append(procs, far.Proc)
					}
				}
			})
		}
	}
	return files, procs
}

// relayedShell checks R2 on a suspect, given where its two sides lead once
// what an exception covers was taken out. program is the path or the name of
// what the process runs.
//
// A relay on one side only is not the shape of a remote shell: curl piped
// into sh reads from the network and answers to a terminal. Both sides have to
// lead to the network. When one process is the relay of both, it is the whole
// shape, and that is high. When they are two, as in a download piped to a
// shell whose output a job runner collects, it is medium.
func relayedShell(p *domain.Process, program string, in, out []relay) (finding, bool) {
	if len(in) == 0 || len(out) == 0 {
		return finding{}, false
	}
	f := finding{rule: RelayedShell, severity: SeverityMedium}

	outFD := 1
	if !passage(p.Stdio[1]) {
		outFD = 2
	}
	if p.Stdio[0].File == p.Stdio[outFD].File {
		f.reasons = append(f.reasons, "standard input and "+stdName(outFD)+" are "+passageName(p.Stdio[0]))
	} else {
		f.reasons = append(f.reasons, "standard input is "+passageName(p.Stdio[0])+" and standard "+stdName(outFD)+" is "+passageName(p.Stdio[outFD]))
	}

	for _, r := range in {
		one := Relay{Key: r.proc, Input: true, InputVia: r.via, Socket: r.sock}
		if i := slices.IndexFunc(out, func(o relay) bool { return o.proc == r.proc }); i >= 0 {
			one.Output, one.OutputVia = true, out[i].via
			f.severity = SeverityHigh
		}
		f.relays = append(f.relays, one)
	}
	for _, r := range out {
		if !slices.ContainsFunc(in, func(i relay) bool { return i.proc == r.proc }) {
			f.relays = append(f.relays, Relay{Key: r.proc, Output: true, OutputVia: r.via, Socket: r.sock})
		}
	}
	// A process that serves both sides is the whole shape: it goes first, and
	// the alert speaks of it.
	whole := func(r Relay) bool { return r.Input && r.Output }
	slices.SortStableFunc(f.relays, func(a, b Relay) int {
		switch {
		case whole(a) && !whole(b):
			return -1
		case whole(b) && !whole(a):
			return 1
		default:
			return 0
		}
	})

	if first := f.relays[0]; whole(first) {
		f.reasons = append(f.reasons, "one process holds the other end of both, and "+describe(first.Socket))
	} else {
		f.reasons = append(f.reasons, "the process its input comes from holds "+describe(in[0].sock)+", and the one its output goes to holds "+describe(out[0].sock))
	}
	if name, ok := interpreter(program); ok {
		f.reasons = append(f.reasons, "the program is named like a shell or a script interpreter and was started to read what it runs from standard input: "+name)
	}
	f.peer = relayPeer(f.relays)
	return f, true
}

// relayPeer returns the remote end of the first relay that has one.
func relayPeer(relays []Relay) netip.AddrPort {
	for i := range relays {
		if p := peer(relays[i].Socket); p.IsValid() {
			return p
		}
	}
	return netip.AddrPort{}
}
