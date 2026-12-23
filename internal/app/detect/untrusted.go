/*
 * @file untrusted.go
 * @brief The detection of an untrusted program: one that gives root away and that somebody other than root controls.
 * @author Santiago Caicedo
 */

package detect

import (
	"github.com/santyxswc/shellwatch/internal/domain"
)

// asGoodAsRoot are the capabilities that lead to all the others: whoever has
// one can become root with it, by itself and in a known way. The rest open one
// door each, such as a low port, and are given to programs of ordinary users
// for that.
const asGoodAsRoot domain.CapSet = 1<<domain.CapChown | 1<<domain.CapDACOverride | 1<<domain.CapDACReadSearch |
	1<<domain.CapFOwner | 1<<domain.CapSetGID | 1<<domain.CapSetUID | 1<<domain.CapSysModule | 1<<domain.CapSysRawIO |
	1<<domain.CapSysPtrace | 1<<domain.CapSysAdmin | 1<<domain.CapMknod | 1<<domain.CapSetFCap

// untrusted checks P4 on a change of credentials that the kernel's own rules
// allow: a program gave its process root, or a capability that leads to it. Is
// that program one that only root controls, and is it where only root puts
// programs.
//
// Only root can make such a program, so a system has those that it was
// installed with, in directories of root. One that belongs to somebody else got
// its capabilities through a bug, as in the ones of OverlayFS: a user makes the
// file in a file system of its own, and the kernel copies it out with
// everything it had. One in a directory where users write is what an intruder
// leaves behind to be root again later: a copy of a shell with the
// set-user-ID bit.
//
// The second is less certain, and less severe. Some programs are unpacked by a
// user and then given to root by hand, in the place where they were.
func untrusted(c *domain.Creds) (finding, bool) {
	if !c.InExec || c.ProgramUnknown {
		return finding{}, false
	}
	var got string
	switch leads := c.Gained() & asGoodAsRoot; {
	case len(becameRoot(c)) > 0:
		got = "it became root by the execution of a program"
	case leads != 0:
		got = "the execution of a program gave it capabilities that lead to root: " + capList(leads)
	default:
		return finding{}, false
	}
	p := &c.Program
	// A set-user-ID program runs as its owner. If that is root and the file
	// system says somebody else, the mount maps ids, and that somebody is how
	// root is written there. Only root can make such a mount.
	var root uint32
	if p.Mode&domain.ModeSetUID != 0 && p.RunsAs == 0 {
		root = p.Owner
	}
	f := finding{rule: UntrustedProgram, severity: SeverityCritical}
	why := outsider("that program", p.Owner, p.Group, p.Mode, root)
	if why == "" {
		f.severity = SeverityHigh
		// A group that may write there was given that by root, as staff is in
		// /usr/local on some systems.
		if why = outsider("the directory that program is in", p.DirOwner, 0, p.DirMode, root); why == "" {
			return finding{}, false
		}
	}
	f.reasons = []string{got, why}
	return f, true
}
