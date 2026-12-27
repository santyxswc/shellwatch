/*
 * @file module.go
 * @brief The detection of a foreign module: one that the kernel took and that is not its own, or that did not come from where its modules are kept.
 * @author Santiago Caicedo
 */

package detect

import (
	"fmt"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// foreignModule checks K1 on a module that the kernel took: is it one of the
// kernel's own, and did it come from where those are kept.
//
// A module is code that runs as the kernel. The ones of a system came with its
// kernel. They are files of root under a directory that has the name of the
// release of that kernel, inside one called modules, and the tools that load
// them look nowhere else. The kernel itself marks a module that was not built
// with it, and one with no signature that it trusts. A rootkit is a module too,
// and it has to go through the same moment. There is no list of names here, of
// modules or of loaders. What counts is what the kernel says about the module
// and which file it read.
//
// A signature that the kernel verified says whose code it is, whatever the
// file. Nothing is raised then.
//
// A file that is not kept with the modules of the kernel, that somebody other
// than root can change, or that has no name in any directory, is high: no
// system loads its modules from there.
//
// A module that the process handed over from its own memory has no file to
// look at. Some tools do that for every module that is compressed, so it is not
// a finding by itself. With a mark of the kernel it is medium, and without one
// it is low, because on a kernel that checks no signatures the mark is only
// what the module says about itself.
//
// A module that is kept with those of the kernel and has a mark is low. That
// is what a driver built on the machine looks like.
//
// contained says that the process is in a container. A container has its own
// files, so what is kept there says nothing about the machine, and any finding
// is high: code of the container runs in the kernel of the machine.
func foreignModule(m *domain.Module, contained bool) (finding, bool) {
	forced := m.Taints&domain.TaintForced != 0
	if m.Signed && !forced {
		return finding{}, false
	}
	// The name is in the words so that another module is not taken for a
	// repeat of this one.
	f := finding{rule: ForeignModule, reasons: []string{fmt.Sprintf("it put the module %s into the running kernel", m.Name)}}
	marks := marksOf(m.Taints)
	switch {
	case m.FromFile:
		why := elsewhere(m)
		switch {
		case why != "":
			f.severity = SeverityHigh
			f.reasons = append(append(f.reasons, why), marks...)
		case len(marks) > 0:
			f.severity = SeverityLow
			f.reasons = append(f.reasons, marks...)
			f.reasons = append(f.reasons, "the file is kept with the modules of the running kernel, and only root can change it")
		default:
			return finding{}, false
		}
	case len(marks) > 0:
		f.severity = SeverityMedium
		f.reasons = append(append(f.reasons, fromNowhere(m)), marks...)
	default:
		f.severity = SeverityLow
		f.reasons = append(f.reasons, fromNowhere(m), "the kernel verified no signature on it: nothing says whose code it is")
	}
	if contained {
		f.severity = SeverityHigh
		f.reasons = append(f.reasons, "it was loaded from inside a container: code of the container runs in the kernel of the machine")
	}
	return f, true
}

// marksOf says in words what the kernel holds against a module, of what makes
// it not the kernel's own.
func marksOf(taints uint64) []string {
	var marks []string
	if taints&domain.TaintOutOfTree != 0 {
		marks = append(marks, "the kernel marked it as not built with it: an out-of-tree module")
	}
	if taints&domain.TaintUnsigned != 0 {
		marks = append(marks, "the kernel found no signature on it that it trusts")
	}
	if taints&domain.TaintForced != 0 {
		marks = append(marks, "it was forced in: it was built for another version of the kernel")
	}
	return marks
}

// elsewhere says why the file that a module was read from is not one that a
// system keeps its modules in. It is empty when it is.
func elsewhere(m *domain.Module) string {
	switch {
	case m.Anonymous:
		return "the file it was read from never was in a directory: it is in the memory of the machine, as one of memfd_create"
	case m.Nameless:
		return "the file it was read from had no name in any directory: it was removed, or never given one"
	}
	if why := outsider("the file it was read from", m.Owner, m.Group, m.Mode, 0); why != "" {
		return why + ": somebody else decides what runs in the kernel"
	}
	if why := outsider("a directory that leads to the file it was read from", m.DirOwner, m.DirGroup, m.DirMode, 0); why != "" {
		return why + ": somebody else can put another file there"
	}
	if !m.Kept {
		return "the file it was read from is not among the modules of the running kernel, which are kept under modules/ and the release of the kernel"
	}
	return ""
}

// fromNowhere says that a module has no file to go by.
func fromNowhere(m *domain.Module) string {
	if m.FromMemory {
		return "the process handed it over from its own memory: there is no file to go and look at"
	}
	return "the sensor did not see where the kernel read it from"
}
