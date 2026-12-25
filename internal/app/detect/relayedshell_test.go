/*
 * @file relayedshell_test.go
 * @brief Tests of R2: what a passage is, which command lines read what they run from it, and where the two
 *        sides of a shell lead.
 * @author Santiago Caicedo
 */

package detect

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Ways a file is opened, as the kernel numbers them.
const (
	forReading = 0
	forWriting = 1
	forBoth    = 2
)

// pipeAt returns the end of the pipe with the given inode.
func pipeAt(ino uint64, flags uint32) domain.Descriptor {
	return domain.Descriptor{File: domain.FileID{Dev: 13, Ino: ino}, Mode: modeFIFO, Flags: flags}
}

// pty returns the terminal side of a pseudo-terminal.
func pty() domain.Descriptor {
	d := ttyFD()
	d.File, d.Flags = domain.FileID{Dev: 24, Ino: 5}, forBoth
	return d
}

// unixAt returns the socket of the machine itself with the given inode.
func unixAt(ino uint64) domain.Descriptor {
	d := unixFD()
	d.File, d.Flags = domain.FileID{Dev: 9, Ino: ino}, forBoth
	return d
}

// netAt returns the given internet socket as the file with the given inode.
func netAt(ino uint64, d domain.Descriptor) domain.Descriptor {
	d.File, d.Flags = domain.FileID{Dev: 9, Ino: ino}, forBoth
	return d
}

// waitingFD returns a TCP socket over IPv4 that is bound and not connected.
func waitingFD() domain.Descriptor {
	return sockFD(domain.Socket{Family: domain.AFInet, Type: domain.SockStream, Protocol: protoTCP, Local: localEnd})
}

// held returns one open file of a process.
func held(p domain.ProcKey, fd uint32, d domain.Descriptor) domain.Holding {
	return domain.Holding{Proc: p, FD: fd, Descriptor: d}
}

// tied returns one open file of a process that the kernel ties to another.
func tied(p domain.ProcKey, fd uint32, d domain.Descriptor, peer domain.FileID) domain.Holding {
	return domain.Holding{Proc: p, FD: fd, Descriptor: d, Peer: peer}
}

// seeing returns a sight that was given these open files.
func seeing(list ...domain.Holding) *sight {
	s := newSight()
	s.add(&domain.Holdings{Held: list})
	return s
}

// shellOn returns a shell with these standard descriptors.
func shellOn(in, out, errOut domain.Descriptor) domain.Process {
	return proc(shKey, initKey, "bash", [3]domain.Descriptor{in, out, errOut})
}

// Processes at the other ends.
var (
	relayKey  = key(30, 300)
	secondKey = key(31, 310)
	catKey    = key(32, 320)
)

func TestOnlyPipesLocalSocketsAndTerminalsArePassages(t *testing.T) {
	char := func(major uint32) domain.Descriptor { return domain.Descriptor{Mode: modeChar, Rdev: major<<20 | 3} }
	tests := []struct {
		name string
		d    domain.Descriptor
		want bool
		says string
	}{
		{name: "pipe", d: pipeFD(), want: true, says: "a pipe"},
		{name: "local socket", d: unixFD(), want: true, says: "a socket of the machine itself"},
		{name: "first terminal major", d: char(136), want: true, says: "a pseudo-terminal"},
		{name: "last terminal major", d: char(143), want: true, says: "a pseudo-terminal"},
		{name: "major below the terminals", d: char(135)},
		{name: "major above the terminals", d: char(144)},
		{name: "null device", d: char(1)},
		{name: "virtual console", d: char(4)},
		{name: "network socket", d: tcpFD()},
		{name: "regular file", d: domain.Descriptor{Mode: modeReg}},
		{name: "closed", d: domain.Descriptor{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := passage(tt.d); got != tt.want {
				t.Fatalf("passage = %v, want %v", got, tt.want)
			}
			if tt.want && passageName(tt.d) != tt.says {
				t.Errorf("passageName = %q, want %q", passageName(tt.d), tt.says)
			}
		})
	}
}

func TestWhichCommandLinesReadTheirProgramFromStandardInput(t *testing.T) {
	tests := []struct {
		name string
		// line is the argument vector, split at spaces.
		line string
		want bool
	}{
		{name: "sh", line: "sh", want: true},
		{name: "bash", line: "bash", want: true},
		{name: "dash", line: "dash", want: true},
		{name: "zsh", line: "zsh", want: true},
		{name: "sh", line: "sh -i", want: true},
		{name: "bash", line: "bash -i", want: true},
		{name: "sh", line: "sh -c id"},
		{name: "bash", line: "bash -lc id"},
		{name: "bash", line: "bash -ec id"},
		{name: "bash", line: "bash -i -c id"},
		{name: "sh", line: "sh -s a b", want: true},
		{name: "bash", line: "bash -s -- a", want: true},
		{name: "bash", line: "bash --", want: true},
		{name: "bash", line: "bash -- script.sh"},
		{name: "bash", line: "bash -- /dev/stdin", want: true},
		{name: "sh", line: "sh -", want: true},
		{name: "sh", line: "sh - script.sh"},
		{name: "bash", line: "bash script.sh"},
		{name: "bash", line: "bash script.sh -i"},
		{name: "bash", line: "bash /dev/stdin", want: true},
		{name: "bash", line: "bash /dev/fd/0", want: true},
		{name: "bash", line: "bash /proc/self/fd/0", want: true},
		{name: "bash", line: "bash -o pipefail", want: true},
		{name: "bash", line: "bash -o pipefail script.sh"},
		{name: "bash", line: "bash -opipefail", want: true},
		{name: "bash", line: "bash -eo pipefail -c id"},
		{name: "bash", line: "bash +o history", want: true},
		{name: "bash", line: "bash --rcfile f", want: true},
		{name: "bash", line: "bash --init-file=f", want: true},
		{name: "bash", line: "bash --norc -i", want: true},
		{name: "bash", line: "-bash", want: true},
		{name: "ksh", line: "ksh -i", want: true},
		{name: "csh", line: "csh -c id"},
		{name: "tcsh", line: "tcsh -i", want: true},
		{name: "fish", line: "fish", want: true},
		{name: "fish", line: "fish --command=id"},
		{name: "fish", line: "fish -C id", want: true},

		{name: "hush", line: "hush", want: true},
		{name: "hush", line: "hush -c id"},
		// A binary that is many programs is none of them until it is known
		// which: applet says so before this is asked.
		{name: "busybox", line: "busybox sh"},
		{name: "busybox", line: "sh"},

		{name: "python", line: "python", want: true},
		{name: "python", line: "python -c pass"},
		{name: "python", line: "python -m http.server"},
		{name: "python", line: "python -", want: true},
		{name: "python", line: "python - a b", want: true},
		{name: "python", line: "python -u", want: true},
		{name: "python", line: "python -i", want: true},
		{name: "python", line: "python -W ignore script.py"},
		{name: "python", line: "python -Wignore", want: true},
		{name: "python", line: "python script.py"},

		{name: "perl", line: "perl", want: true},
		{name: "perl", line: "perl -e 1"},
		{name: "perl", line: "perl -E 1"},
		{name: "perl", line: "perl -w", want: true},
		{name: "perl", line: "perl -Mfeature=say", want: true},
		{name: "perl", line: "perl -MPOSIX -e x"},
		{name: "perl", line: "perl -Iextlib", want: true},
		{name: "perl", line: "perl -I lib", want: true},
		{name: "perl", line: "perl -I lib script.pl"},
		{name: "perl", line: "perl -lne print"},
		{name: "perl", line: "perl -pi -e s/a/b/"},
		{name: "perl", line: "perl -F: -lane x"},
		{name: "ruby", line: "ruby", want: true},
		{name: "ruby", line: "ruby -e 1"},
		{name: "ruby", line: "ruby -I lib", want: true},
		{name: "ruby", line: "ruby -ruri", want: true},
		{name: "ruby", line: "ruby -Ku", want: true},
		{name: "ruby", line: "ruby -x", want: true},
		{name: "node", line: "node", want: true},
		{name: "node", line: "node -e 1"},
		{name: "node", line: "node --eval=x"},
		{name: "node", line: "node -r mod", want: true},
		{name: "node", line: "node --require mod", want: true},
		{name: "node", line: "node --loader mod", want: true},
		{name: "node", line: "node --experimental-loader mod", want: true},
		{name: "nodejs", line: "nodejs -p 1"},
		{name: "php", line: "php", want: true},
		{name: "php", line: "php -r 1;"},
		{name: "php", line: "php -f index.php"},
		{name: "php", line: "php -a", want: true},
		{name: "php", line: "php -d a=b", want: true},
		{name: "php", line: "php -S 127.0.0.1:8000"},
		{name: "php", line: "php -F f"},
		{name: "php", line: "php -i"},
		{name: "php", line: "php -v"},
		{name: "php", line: "php -d a=i", want: true},
		{name: "lua", line: "lua", want: true},
		{name: "lua", line: "lua -e x=1"},
		{name: "lua", line: "lua -l mod", want: true},
		{name: "tclsh", line: "tclsh", want: true},
		{name: "tclsh", line: "tclsh script.tcl"},
		{name: "awk", line: "awk"},
		{name: "gawk", line: "gawk -f -"},
		{name: "pwsh", line: "pwsh", want: true},
		{name: "pwsh", line: "pwsh -Command id"},
		{name: "cat", line: "cat"},
	}
	for _, tt := range tests {
		t.Run(tt.name+": "+tt.line, func(t *testing.T) {
			if got := readsStdin(tt.name, strings.Fields(tt.line)); got != tt.want {
				t.Errorf("readsStdin(%q, %q) = %v, want %v", tt.name, strings.Fields(tt.line), got, tt.want)
			}
		})
	}
}

func TestABusyBoxBinaryIsTheProgramItWasAskedToBe(t *testing.T) {
	tests := []struct {
		name    string
		program string
		line    string
		want    string
		args    string
		// reads says that what comes out is a shell that takes its commands
		// from standard input.
		reads bool
	}{
		{name: "named on the command line", program: "/bin/busybox", line: "busybox sh", want: "sh", args: "sh", reads: true},
		{name: "with options", program: "/bin/busybox", line: "busybox ash -i", want: "ash", args: "ash -i", reads: true},
		{name: "its other shell", program: "busybox", line: "busybox hush", want: "hush", args: "hush", reads: true},
		{name: "a shell given a command", program: "busybox", line: "busybox sh -c id", want: "sh", args: "sh -c id"},
		{name: "another applet", program: "busybox", line: "busybox nc 10.0.0.9 4444", want: "nc", args: "nc 10.0.0.9 4444"},
		{name: "no applet", program: "busybox", line: "busybox", want: "busybox", args: "busybox"},
		{name: "called by a link", program: "busybox", line: "sh", want: "sh", args: "sh", reads: true},
		{name: "called by a path", program: "busybox", line: "/bin/sh", want: "sh", args: "/bin/sh", reads: true},
		{name: "called as the shell of a login", program: "busybox", line: "-ash", want: "ash", args: "-ash", reads: true},
		{name: "a link given a command", program: "busybox", line: "/bin/sh -c x", want: "sh", args: "/bin/sh -c x"},
		{name: "an applet given the word sh", program: "busybox", line: "grep sh", want: "grep", args: "grep sh"},
		{name: "an applet named on the command line and given the word sh", program: "busybox", line: "busybox grep sh", want: "grep", args: "grep sh"},
		{name: "a version in its name", program: "/bin/busybox1.36", line: "busybox1.36 sh -i", want: "sh", args: "sh -i", reads: true},
		{name: "arguments that are not known", program: "busybox", want: "busybox"},
		{name: "another program", program: "/usr/bin/bash", line: "bash -i", want: "/usr/bin/bash", args: "bash -i", reads: true},
		{name: "another program given its name", program: "/usr/bin/cat", line: "busybox sh", want: "/usr/bin/cat", args: "busybox sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program, args := applet(tt.program, strings.Fields(tt.line))
			if program != tt.want || strings.Join(args, " ") != tt.args {
				t.Errorf("applet(%q, %q) = %q with %q, want %q with %q", tt.program, tt.line, program, args, tt.want, tt.args)
			}
			name, ok := interpreter(program)
			if got := ok && readsStdin(strings.TrimRight(name, versionChars), args); got != tt.reads {
				t.Errorf("%q with %q reads its commands from standard input: %v, want %v", program, args, got, tt.reads)
			}
		})
	}
}

func TestArgumentsThatAreMissingAreReadAsNone(t *testing.T) {
	for name, want := range map[string]bool{"bash": true, "python": true, "pwsh": true, "busybox": false, "awk": false, "": false} {
		if got := readsStdin(name, nil); got != want {
			t.Errorf("readsStdin(%q, nil) = %v, want %v", name, got, want)
		}
	}
}

func TestAReaderTakesWhatItRunsFromAPassageAndAnswersToOne(t *testing.T) {
	pipes := [3]domain.Descriptor{pipeFD(), pipeFD(), pipeFD()}
	file := domain.Descriptor{Mode: modeReg}
	tests := []struct {
		name    string
		stdio   [3]domain.Descriptor
		program string
		args    []string
		kernel  bool
		want    bool
	}{
		{name: "pipes", stdio: pipes, program: "/bin/bash", want: true},
		{name: "terminal", stdio: quiet, program: "/bin/bash", want: true},
		{name: "local sockets", stdio: [3]domain.Descriptor{unixFD(), unixFD(), unixFD()}, program: "sh", want: true},
		{name: "output only", stdio: [3]domain.Descriptor{pipeFD(), pipeFD(), file}, program: "sh", want: true},
		{name: "error only", stdio: [3]domain.Descriptor{pipeFD(), file, pipeFD()}, program: "sh", want: true},
		{name: "no way back", stdio: [3]domain.Descriptor{pipeFD(), file, file}, program: "sh"},
		{name: "input from a file", stdio: [3]domain.Descriptor{file, pipeFD(), pipeFD()}, program: "sh"},
		{name: "input from the network", stdio: netIn, program: "sh"},
		{name: "versioned interpreter", stdio: pipes, program: "/usr/bin/python3.12", want: true},
		{name: "not an interpreter", stdio: pipes, program: "/usr/bin/cat"},
		{name: "no program", stdio: pipes},
		{name: "a command on the line", stdio: pipes, program: "sh", args: []string{"sh", "-c", "id"}},
		{name: "kernel thread", stdio: pipes, program: "sh", kernel: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := proc(shKey, initKey, "x", tt.stdio)
			p.KernelThread = tt.kernel
			if got := reader(&p, tt.program, tt.args); got != tt.want {
				t.Errorf("reader = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTheOtherEndOfAPipeIsWhoOpenedItTheOtherWay(t *testing.T) {
	s := seeing(
		held(shKey, 0, pipeAt(100, forReading)),
		held(shKey, 9, pipeAt(100, forWriting)),
		held(relayKey, 1, pipeAt(100, forWriting)),
		held(secondKey, 0, pipeAt(100, forReading)),
		held(catKey, 3, pipeAt(100, forBoth)),
		held(otherKey, 1, pipeAt(101, forWriting)),
	)
	procs := func(list []domain.Holding) []domain.ProcKey {
		var out []domain.ProcKey
		for _, h := range list {
			out = append(out, h.Proc)
		}
		return out
	}
	if got, want := procs(s.ends(pipeAt(100, forReading), shKey, input)), []domain.ProcKey{relayKey, catKey}; !slices.Equal(got, want) {
		t.Errorf("writers = %v, want %v", got, want)
	}
	if got, want := procs(s.ends(pipeAt(100, forWriting), shKey, output)), []domain.ProcKey{secondKey, catKey}; !slices.Equal(got, want) {
		t.Errorf("readers = %v, want %v", got, want)
	}
}

func TestTheOtherEndOfATerminalOrALocalSocketIsTheFileTiedToIt(t *testing.T) {
	for _, d := range []domain.Descriptor{pty(), unixAt(6)} {
		s := seeing(
			held(shKey, 0, d),
			tied(shKey, 7, unixAt(90), d.File),
			tied(relayKey, 4, unixAt(91), d.File),
			held(otherKey, 4, d),
		)
		for _, sd := range []side{input, output} {
			got := s.ends(d, shKey, sd)
			if len(got) != 1 || got[0].Proc != relayKey {
				t.Errorf("ends of %s, side %d = %+v, want the relay alone", passageName(d), sd, got)
			}
		}
	}
}

func TestAnOpenFileBroughtTwiceIsCountedOnce(t *testing.T) {
	s := seeing(held(relayKey, 1, pipeAt(100, forWriting)))
	s.add(&domain.Holdings{Held: []domain.Holding{held(relayKey, 1, pipeAt(100, forWriting))}})
	if len(s.byFile[pipeAt(100, 0).File]) != 1 || len(s.byProc[relayKey]) != 1 {
		t.Errorf("byFile %v, byProc %v, want one each", s.byFile, s.byProc)
	}
}

func TestAProcessAskedAboutByPidCountsAsAsked(t *testing.T) {
	s := newSight()
	s.add(&domain.Holdings{Procs: []domain.ProcKey{{PID: relayKey.PID}, secondKey}})
	if !s.asked(relayKey) || !s.asked(secondKey) || s.asked(catKey) || s.asked(key(secondKey.PID, 1)) {
		t.Errorf("procs = %v", s.procs)
	}
}

func TestTheConnectionShownIsAConnectedOneWithTheLowestNumber(t *testing.T) {
	connected, waiting, listening := tcpFD(), waitingFD(), listenFD()
	other := tcpFD()
	other.Sock.Remote = netip.MustParseAddrPort("192.0.2.7:53")
	tests := []struct {
		name string
		list []domain.Holding
		want domain.Socket
		none bool
	}{
		{name: "nothing held", none: true},
		{name: "only a pipe and a local socket", list: []domain.Holding{
			held(relayKey, 3, pipeAt(1, forReading)), held(relayKey, 4, unixAt(2)),
		}, none: true},
		{name: "only listening", list: []domain.Holding{held(relayKey, 3, netAt(1, listening))}, none: true},
		{name: "not connected yet", list: []domain.Holding{held(relayKey, 3, netAt(1, waiting))}, want: waiting.Sock},
		{name: "connected over unconnected", list: []domain.Holding{
			held(relayKey, 3, netAt(1, waiting)), held(relayKey, 8, netAt(2, connected)),
		}, want: connected.Sock},
		{name: "lowest number", list: []domain.Holding{
			held(relayKey, 8, netAt(2, connected)), held(relayKey, 5, netAt(3, other)),
		}, want: other.Sock},
		{name: "listening ignored", list: []domain.Holding{
			held(relayKey, 3, netAt(1, listening)), held(relayKey, 4, netAt(2, connected)),
		}, want: connected.Sock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := seeing(tt.list...).connection(relayKey)
			if ok == tt.none || got != tt.want {
				t.Errorf("connection = %+v, %v", got, ok)
			}
		})
	}
}

func TestWhereASideLeads(t *testing.T) {
	sock := tcpFD().Sock
	net := netAt(900, tcpFD())
	in, out := pipeAt(100, forReading), pipeAt(101, forWriting)
	fifo := func(flags uint32) domain.Descriptor { return pipeAt(200, flags) }
	// behind returns a relay that holds the network and writes to a descriptor
	// that the cat reads from, which writes to the input of the shell.
	chain := []domain.Holding{
		held(catKey, 0, fifo(forReading)),
		held(catKey, 1, pipeAt(100, forWriting)),
		held(relayKey, 3, net),
		held(relayKey, 4, fifo(forWriting)),
	}
	tests := []struct {
		name  string
		shell domain.Process
		side  side
		list  []domain.Holding
		want  []relay
	}{
		{
			name: "direct input", shell: shellOn(in, out, out), side: input,
			list: []domain.Holding{held(relayKey, 1, pipeAt(100, forWriting)), held(relayKey, 3, net)},
			want: []relay{{proc: relayKey, sock: sock}},
		},
		{
			name: "output and error to one process count once", shell: shellOn(in, out, out), side: output,
			list: []domain.Holding{held(relayKey, 0, pipeAt(101, forReading)), held(relayKey, 3, net)},
			want: []relay{{proc: relayKey, sock: sock}},
		},
		{
			name: "output and error to two processes", shell: shellOn(in, out, pipeAt(102, forWriting)), side: output,
			list: []domain.Holding{
				held(relayKey, 0, pipeAt(101, forReading)), held(relayKey, 3, net),
				held(secondKey, 0, pipeAt(102, forReading)), held(secondKey, 3, net),
			},
			want: []relay{{proc: relayKey, sock: sock}, {proc: secondKey, sock: sock}},
		},
		{
			name: "through a program that passes data on", shell: shellOn(in, out, out), side: input, list: chain,
			want: []relay{{proc: relayKey, via: catKey, sock: sock}},
		},
		{
			name: "through it the other way round", shell: shellOn(in, out, out), side: output,
			list: []domain.Holding{
				held(catKey, 0, pipeAt(101, forReading)), held(catKey, 1, fifo(forWriting)),
				held(relayKey, 3, net), held(relayKey, 4, fifo(forReading)),
			},
			want: []relay{{proc: relayKey, via: catKey, sock: sock}},
		},
		{
			name: "not through a pipe in the wrong direction", shell: shellOn(in, out, out), side: input,
			list: []domain.Holding{
				held(catKey, 1, pipeAt(100, forWriting)), held(catKey, 5, fifo(forWriting)),
				held(relayKey, 3, net), held(relayKey, 4, fifo(forReading)),
			},
		},
		{
			name: "not two steps", shell: shellOn(in, out, out), side: input,
			list: []domain.Holding{
				held(catKey, 0, fifo(forReading)), held(catKey, 1, pipeAt(100, forWriting)),
				held(secondKey, 0, pipeAt(201, forReading)), held(secondKey, 1, fifo(forWriting)),
				held(relayKey, 3, net), held(relayKey, 4, pipeAt(201, forWriting)),
			},
		},
		{
			name: "no step after a terminal", shell: shellOn(pty(), pty(), pty()), side: input,
			list: []domain.Holding{
				tied(catKey, 4, unixAt(91), pty().File), held(catKey, 0, fifo(forReading)),
				held(relayKey, 3, net), held(relayKey, 4, fifo(forWriting)),
			},
		},
		{
			name: "no step after a local socket", shell: shellOn(unixAt(6), unixAt(6), unixAt(6)), side: input,
			list: []domain.Holding{
				tied(catKey, 4, unixAt(91), unixAt(6).File), held(catKey, 0, fifo(forReading)),
				held(relayKey, 3, net), held(relayKey, 4, fifo(forWriting)),
			},
		},
		{
			name:  "a side that is a file leads nowhere",
			shell: shellOn(domain.Descriptor{File: in.File, Mode: modeReg}, out, out), side: input,
			list: []domain.Holding{held(relayKey, 1, pipeAt(100, forWriting)), held(relayKey, 3, net)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := seeing(tt.list...).relays(&tt.shell, tt.side); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("relays = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestWhatIsAskedNextGoesOneStepAtATime(t *testing.T) {
	net := netAt(900, tcpFD())
	p := shellOn(pipeAt(100, forReading), pipeAt(101, forWriting), pipeAt(101, forWriting))
	s := newSight()
	step := func(wantFiles []domain.FileID, wantProcs []domain.ProcKey) {
		t.Helper()
		files, procs := s.wants(&p)
		if !slices.Equal(files, wantFiles) || !slices.Equal(procs, wantProcs) {
			t.Fatalf("wants = %v, %v, want %v, %v", files, procs, wantFiles, wantProcs)
		}
	}
	file := func(ino uint64) domain.FileID { return pipeAt(ino, 0).File }

	// Round 1: who holds the other ends. Output and error are the same file.
	step([]domain.FileID{file(100), file(101), file(101)}, nil)
	s.add(&domain.Holdings{
		Files: []domain.FileID{file(100), file(101)},
		Held: []domain.Holding{
			held(catKey, 1, pipeAt(100, forWriting)),
			held(secondKey, 0, pipeAt(101, forReading)),
		},
	})
	// Round 2: what those hold.
	step(nil, []domain.ProcKey{catKey, secondKey, secondKey})
	s.add(&domain.Holdings{
		Procs: []domain.ProcKey{catKey, secondKey},
		Held:  []domain.Holding{held(catKey, 0, pipeAt(200, forReading)), held(secondKey, 3, net)},
	})
	// Round 3: who holds the other end of the pipe of the one without network.
	step([]domain.FileID{file(200)}, nil)
	s.add(&domain.Holdings{Files: []domain.FileID{file(200)}, Held: []domain.Holding{held(relayKey, 4, pipeAt(200, forWriting))}})
	// Round 4: what that one holds.
	step(nil, []domain.ProcKey{relayKey})
	s.add(&domain.Holdings{Procs: []domain.ProcKey{relayKey}, Held: []domain.Holding{held(relayKey, 3, net)}})
	step(nil, nil)
}

func TestNothingIsAskedBeyondATerminalWhoseHolderHasNoNetwork(t *testing.T) {
	p := shellOn(pty(), pty(), pty())
	s := newSight()
	s.add(&domain.Holdings{
		Files: []domain.FileID{pty().File},
		Procs: []domain.ProcKey{catKey},
		Held:  []domain.Holding{tied(catKey, 4, unixAt(91), pty().File), held(catKey, 0, pipeAt(200, forReading))},
	})
	if files, procs := s.wants(&p); files != nil || procs != nil {
		t.Errorf("wants = %v, %v, want nothing", files, procs)
	}
}

func TestBothSidesMustLeadToTheNetwork(t *testing.T) {
	p := shellOn(pipeAt(100, forReading), pipeAt(101, forWriting), pipeAt(101, forWriting))
	one := []relay{{proc: relayKey, sock: tcpFD().Sock}}
	for name, sides := range map[string][2][]relay{"neither": {}, "input only": {one, nil}, "output only": {nil, one}} {
		if f, ok := relayedShell(&p, "bash", false, sides[0], sides[1]); ok {
			t.Errorf("%s: finding = %+v, want none", name, f)
		}
	}
}

func TestHowARelayedShellIsJudged(t *testing.T) {
	remote, waiting := tcpFD().Sock, waitingFD().Sock
	other := remote
	other.Remote = netip.MustParseAddrPort("192.0.2.7:53")
	in, out := pipeAt(100, forReading), pipeAt(101, forWriting)
	remoteText := "a TCP socket connected to 10.0.0.9 port 4444"
	named := "the program is named like a shell or a script interpreter and was started to read what it runs " +
		"from standard input: bash"
	tests := []struct {
		name     string
		shell    domain.Process
		program  string
		in, out  []relay
		severity Severity
		reasons  []string
		relays   []Relay
		peer     netip.AddrPort
	}{
		{
			name: "one relay for both", shell: shellOn(in, out, out), program: "/bin/bash",
			in: []relay{{proc: relayKey, sock: remote}}, out: []relay{{proc: relayKey, sock: remote}},
			severity: SeverityHigh,
			reasons: []string{
				"standard input is a pipe and standard output is a pipe",
				"one process holds the other end of both, and " + remoteText,
				named,
			},
			relays: []Relay{{Key: relayKey, Input: true, Output: true, Socket: remote}},
			peer:   remoteEnd,
		},
		{
			name: "one terminal", shell: shellOn(pty(), pty(), pty()), program: "bash",
			in: []relay{{proc: relayKey, sock: remote}}, out: []relay{{proc: relayKey, sock: remote}},
			severity: SeverityHigh,
			reasons: []string{
				"standard input and output are a pseudo-terminal",
				"one process holds the other end of both, and " + remoteText,
				named,
			},
			relays: []Relay{{Key: relayKey, Input: true, Output: true, Socket: remote}},
			peer:   remoteEnd,
		},
		{
			name: "two relays and only standard error", program: "/opt/x/tool",
			shell: shellOn(in, domain.Descriptor{Mode: modeReg}, out),
			in:    []relay{{proc: relayKey, via: catKey, sock: waiting}}, out: []relay{{proc: secondKey, sock: other}},
			severity: SeverityMedium,
			reasons: []string{
				"standard input is a pipe and standard error is a pipe",
				"the process its input comes from holds a TCP socket bound to port 40000 and not connected" +
					", and the one its output goes to holds a TCP socket connected to 192.0.2.7 port 53",
			},
			relays: []Relay{
				{Key: relayKey, Input: true, InputVia: catKey, Socket: waiting},
				{Key: secondKey, Output: true, Socket: other},
			},
			peer: other.Remote,
		},
		{
			name: "one relay behind another process on the output only", shell: shellOn(in, out, out), program: "bash",
			in: []relay{{proc: relayKey, sock: remote}}, out: []relay{{proc: relayKey, via: catKey, sock: remote}},
			severity: SeverityHigh,
			reasons: []string{
				"standard input is a pipe and standard output is a pipe",
				"one process holds the other end of both, and " + remoteText,
				named,
			},
			relays: []Relay{{Key: relayKey, Input: true, Output: true, OutputVia: catKey, Socket: remote}},
			peer:   remoteEnd,
		},
		{
			name: "one relay behind a different process on each side", shell: shellOn(in, out, out), program: "bash",
			in:       []relay{{proc: relayKey, via: catKey, sock: remote}},
			out:      []relay{{proc: relayKey, via: otherKey, sock: remote}},
			severity: SeverityHigh,
			reasons: []string{
				"standard input is a pipe and standard output is a pipe",
				"one process holds the other end of both, and " + remoteText,
				named,
			},
			relays: []Relay{{Key: relayKey, Input: true, Output: true, InputVia: catKey, OutputVia: otherKey, Socket: remote}},
			peer:   remoteEnd,
		},
		{
			name: "a relay of both sides goes before one of a single side", shell: shellOn(in, out, out), program: "bash",
			in:       []relay{{proc: relayKey, sock: other}, {proc: secondKey, sock: remote}},
			out:      []relay{{proc: secondKey, sock: remote}},
			severity: SeverityHigh,
			reasons: []string{
				"standard input is a pipe and standard output is a pipe",
				"one process holds the other end of both, and " + remoteText,
				named,
			},
			relays: []Relay{
				{Key: secondKey, Input: true, Output: true, Socket: remote},
				{Key: relayKey, Input: true, Socket: other},
			},
			peer: remoteEnd,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := relayedShell(&tt.shell, tt.program, false, tt.in, tt.out)
			if !ok {
				t.Fatal("no finding")
			}
			want := finding{rule: RelayedShell, severity: tt.severity, reasons: tt.reasons, relays: tt.relays, peer: tt.peer}
			if !reflect.DeepEqual(f, want) {
				t.Errorf("finding = %+v\nwant      %+v", f, want)
			}
		})
	}
}
