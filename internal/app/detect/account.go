/*
 * @file account.go
 * @brief The detection of a change to the files of the accounts: the ones that say who may log in and who may become root.
 * @author Santiago Caicedo
 */

package detect

import (
	"fmt"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// accountContext is what the engine knows about the process that changed a
// file, beyond what the event says.
type accountContext struct {
	// locked says that the process took a lock of the files of the accounts
	// before the change.
	locked bool
	// contained says that the process is in a container.
	contained bool
	// suspect says that the process, or one it descends from, belongs to an
	// incident that is open.
	suspect bool
	// alias is the file of the accounts that the file of the event also is,
	// when it was seen being given the name of the event: its path, and what
	// it is to the accounts.
	alias     string
	aliasRole domain.AccountRole
}

// accountAlias is a file of the accounts that has another name in its
// directory: where it is, and what it is to the accounts.
type accountAlias struct {
	path string
	role domain.AccountRole
}

// listed reports whether a role is that of a file of the accounts.
func listed(role domain.AccountRole) bool {
	return role == domain.Accounts || role == domain.Elevation
}

// aliasOf returns the file of the accounts that a change gave one more name
// to, in its own directory.
func aliasOf(c *domain.AccountChange) (accountAlias, bool) {
	if c.How != domain.AccountLinked || !listed(c.OtherRole()) {
		return accountAlias{}, false
	}
	return accountAlias{path: c.Dir.Path() + "/" + c.Other, role: c.OtherRole()}, true
}

// accountChange checks A1 on a change to a file of the directories where the
// accounts are: is the file one that says who may log in or who may become
// root, and was it changed the way a system changes it.
//
// A list of files cannot be avoided here, and it is in the domain: these files
// are what the system reads to know who is who. There is no list of programs.
// Three things are true of the tools that a system changes these files with,
// whatever they are called, and each is something that the kernel saw.
//
// Root does it, with a program that only root can change, from the machine
// itself. A process that is not root, a program that somebody else can write
// to, a process in a container and one whose standard input or output is a
// connection are high.
//
// The file is not written into. The tools write a new file next to it and give
// it the name, so that nobody ever reads half a file. A write into the file
// where it is, a cut, and an open that is only to write are medium. So is a
// symbolic link in its place, and another name for the file somewhere else. A
// file that was not there and is made counts as a new file given the name.
//
// For the four files of the users and the groups, the process holds the lock
// that the system has for them: lckpwdf(3) and systemd lock /etc/.pwd.lock, and
// the tools of shadow also make a lock next to the file. A new file put in
// place without the lock is medium. With the lock nothing is raised, unless
// who did it is a finding by itself, or the process belongs to an incident:
// then it is low, and joins it.
//
// The files of sudo and doas have no lock that every tool takes. visudo and a
// package give the name to a new file, and that is low: it is told every time,
// because few changes matter more, and it is what an intruder with care does
// too.
func accountChange(c *domain.AccountChange, ctx accountContext) (finding, bool) {
	role, path, how := c.Role(), c.Path(), manner(c)
	// extra says that the file got one more name next to it, and the file
	// under its own name is as it was.
	extra := false
	if !listed(role) || c.How == domain.AccountLinked && listed(c.OtherRole()) {
		switch alias, ok := aliasOf(c); {
		case ok:
			// The event is about the new name, and the file is the other.
			role, path, extra = alias.role, alias.path, true
			how = fmt.Sprintf("it gave the file one more name, %s: it can be written under that name", c.Name)
		case ctx.alias != "" && inPlace(c):
			// A name that the sensor saw the file get.
			role, path = ctx.aliasRole, ctx.alias
			how = fmt.Sprintf("it wrote into the file under another name that it has, %s", c.Path())
		default:
			return finding{}, false
		}
	}
	what := "one of the files that say who may log in to the machine"
	if role == domain.Elevation {
		what = "one of the files that say who may become root"
	}
	f := finding{rule: AccountChange, reasons: []string{fmt.Sprintf("it changed %s, %s", path, what), how}}

	// What the way it was done says by itself. With found unset it says
	// nothing: that is how the tools of the accounts do it.
	found := true
	switch {
	case inPlace(c):
		f.severity = SeverityMedium
		f.reasons = append(f.reasons, "the tools of a system do not write into this file: they write a new one and give it the name")
	case c.How == domain.AccountSymlinked:
		f.severity = SeverityMedium
		f.reasons = append(f.reasons, "whoever can change the file that the link leads to decides what this one says")
	case c.How == domain.AccountLinkedOut:
		f.severity = SeverityMedium
		f.reasons = append(f.reasons, "nothing that a system does needs a name for this file in another directory")
	case extra && role == domain.Accounts && ctx.locked:
		// vipw keeps the file that was there under a second name, as a
		// copy. What is written under that name later is told then.
		found = false
		f.severity = SeverityLow
		f.reasons = append(f.reasons, "it was done under the lock of the accounts, as the tools that keep a copy of the file do")
	case extra:
		f.severity = SeverityMedium
		f.reasons = append(f.reasons, "it was done without the lock that the tools of the accounts take first")
	case !replaces(c):
		f.severity = SeverityMedium
		f.reasons = append(f.reasons, "it is not one of the ways that a file is put in the place of another")
	case role == domain.Elevation:
		f.severity = SeverityLow
		f.reasons = append(f.reasons, "there is a new file under the name, as visudo and the packages leave one: it is told because few changes matter more")
	case role == domain.Accounts && ctx.locked:
		found = false
		f.severity = SeverityLow
		f.reasons = append(f.reasons, "there is a new file under the name, put there under the lock of the accounts, as the tools of a system do")
	default:
		f.severity = SeverityMedium
		f.reasons = append(f.reasons, "there is a new file under the name, and the process did not take the lock that the tools of the accounts take first")
	}

	// Who did it, and from where.
	for _, worse := range []struct {
		is  bool
		why string
	}{
		{c.EUID != 0, fmt.Sprintf("it runs as user %d, and not as root", c.EUID)},
		{!c.Exe.IsZero() && !trusted(c.ExeOwner, c.ExeMode), "somebody other than root can change the program that did it"},
		{ctx.contained, "it was done from inside a container, and the file is that of the machine"},
		{conduit(c.Stdio[0]) || conduit(c.Stdio[1]), "its standard input or output is a connection to another machine"},
	} {
		if worse.is {
			found = true
			f.severity = SeverityHigh
			f.reasons = append(f.reasons, worse.why)
		}
	}
	if !found && ctx.suspect {
		found = true
		f.reasons = append(f.reasons, "the process belongs to an incident that is open")
	}
	if !found {
		return finding{}, false
	}
	return f, true
}

// inPlace reports whether a change wrote into a file that was there, where it
// is, and did not put another file in its place. A file that the open made is
// a new file under the name, however it was written.
func inPlace(c *domain.AccountChange) bool {
	switch c.How {
	case domain.AccountCut:
		return true
	case domain.AccountWritten:
		return !c.Created
	case domain.AccountOpened:
		return c.WriteOnly && !c.Created
	default:
		return false
	}
}

// replaces reports whether a change put a file under the name: one that was
// written somewhere else, or one that the open made.
func replaces(c *domain.AccountChange) bool {
	switch c.How {
	case domain.AccountRenamed, domain.AccountLinked:
		return true
	case domain.AccountOpened, domain.AccountWritten:
		return c.Created
	default:
		return false
	}
}

// manner says in words how a file was changed.
func manner(c *domain.AccountChange) string {
	switch c.How {
	case domain.AccountOpened:
		switch {
		case c.WriteOnly && c.Created:
			return "it made the file, to write it where it is: there was none with that name"
		case c.WriteOnly:
			return "it opened the file only to write, where it is"
		default:
			return "it made the file: there was none with that name"
		}
	case domain.AccountWritten:
		switch {
		case c.Mapped:
			return "it mapped the file so that what it writes to memory goes into it, where it is"
		case c.Created:
			return "it made the file and wrote it where it is: there was none with that name"
		}
		return "it wrote into the file, where it is"
	case domain.AccountCut:
		return "it cut the file to another length, where it is"
	case domain.AccountRenamed:
		return fmt.Sprintf("it gave the name to another file, which was called %s", c.Other)
	case domain.AccountLinked:
		return fmt.Sprintf("it gave the name to a file that exists, which is also called %s", c.Other)
	case domain.AccountSymlinked:
		return fmt.Sprintf("it made the name a link that leads to %s", c.Other)
	case domain.AccountLinkedOut:
		return fmt.Sprintf("it gave the file one more name, %s, in another directory: it can be written under that name", c.Other)
	default:
		return "it changed the file in a way that the sensor does not know"
	}
}
