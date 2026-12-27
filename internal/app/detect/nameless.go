/*
 * @file nameless.go
 * @brief The detection of a nameless program: one whose file had no name in any directory when it was executed.
 * @author Santiago Caicedo
 */

package detect

import (
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// nameless checks X1 on the execution of a program: is the file that runs one
// that somebody could go and look at.
//
// A program is a file, and a file has a name in a directory. The kernel also
// executes a file that has none: one that memfd_create made in the memory of
// the machine, one that was opened with O_TMPFILE, and one that was removed
// while a descriptor to it was held. Nothing is left to examine once the
// process ends, and that is why an intruder does it. There is no list of paths
// here. The kernel counts the names of a file, and the count was zero.
//
// was is the image that the process ran until this execution: the program that
// asked for it. Two things that software does on purpose are told by it.
//
// A process that executes again the file it was already running, through
// /proc/self/exe, runs nothing new. If that file has no name, an upgrade
// replaced it in the meantime. Nothing is raised.
//
// A process that executes a copy of the program it was running is what the
// runtimes of containers do, so that a container cannot write to the program
// of the machine. The copy has the size of the original. It is raised as low
// when only root can change the original, and an exception that names the
// original silences it. Whoever makes a file of that size on purpose gets the
// same.
func nameless(x *domain.Exec, was *proctable.Image) (finding, bool) {
	if !x.Nameless || x.KernelThread {
		return finding{}, false
	}
	asked := !was.Exe.IsZero()
	if asked && was.Exe == x.Exe && was.ExeSize == x.ExeSize {
		return finding{}, false
	}
	f := finding{rule: NamelessProgram, severity: SeverityMedium}
	if x.Anonymous {
		f.severity = SeverityHigh
		f.reasons = []string{"the file it runs was never in a directory: it is in the memory of the machine, as one of memfd_create"}
	} else {
		f.reasons = []string{"the file it runs had no name in any directory when it was executed: it was removed, or never given one"}
	}
	f.reasons = append(f.reasons, "nobody can go and look at that file, and nothing of it is left when the process ends")
	if asked && x.ExeSize != 0 && was.ExeSize == x.ExeSize && trusted(was.ExeOwner, was.ExeMode) {
		f.severity = SeverityLow
		f.reasons = append(f.reasons, "it has the size of the program that asked for it, which only root can change: a program that runs a copy of itself")
	}
	return f, true
}

// asking returns a process as an exception for X1 sees it: running the program
// that asked for the execution, not the file with no name that it runs now.
// Such a file has no identity that an exception could name. The program that
// executed it has one.
func asking(p *domain.Process, was *proctable.Image) domain.Process {
	q := *p
	q.Exe, q.ExeLayer, q.ExeSize, q.ExeOwner, q.ExeMode = was.Exe, was.ExeLayer, was.ExeSize, was.ExeOwner, was.ExeMode
	return q
}
