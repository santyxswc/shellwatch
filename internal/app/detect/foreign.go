/*
 * @file foreign.go
 * @brief The detection of foreign code: a process with privileges that a program gave it runs code that is not of root.
 * @author Santiago Caicedo
 */

package detect

import (
	"fmt"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// foreign checks P3 on a file whose code a process is going to run.
//
// A set-user-ID program lets anybody run its code as root, and that is safe
// only while nobody but root decides what the code is. The program is of root,
// and so are the dynamic loader and the libraries it asks for. A bug in any of
// them that lets the user choose a path ends here: the process loads a library
// of the user, or executes a program of the user, still as root.
//
// It says nothing about which bug it was, and there is no list of programs or
// of directories. What counts is who can write the file. The owner of the
// program that gave the privileges is trusted as well as root, for a program
// that is not of root and that root gave capabilities to: whoever owns it
// decides about its code already, and about the groups that may write to it.
func foreign(c *domain.Code) (finding, bool) {
	why := outsider("that file", c.Owner, c.Group, c.Mode, c.Giver.Owner)
	if why == "" {
		return finding{}, false
	}
	return finding{
		rule:     ForeignCode,
		severity: SeverityCritical,
		reasons: []string{
			"it has privileges that the execution of a program gave it, and it is about to run code from another file",
			why + ": somebody else decides what runs with those privileges",
		},
	}, true
}

// outsider says who, other than root and one more user that is trusted,
// decides what is in a file or in a directory. It is empty when nobody does.
// what is how to call it.
//
// The groups of a file of the trusted user are the business of that user. Only
// the ones of a file of root are looked at.
func outsider(what string, owner, group, mode, trusted uint32) string {
	switch {
	case mode&domain.ModeWorldWritable != 0:
		return "every user can write to " + what
	case owner != 0 && owner != trusted:
		return fmt.Sprintf("%s belongs to user %d, and not to root", what, owner)
	case owner == 0 && group != 0 && mode&domain.ModeGroupWritable != 0:
		return fmt.Sprintf("every user of group %d can write to %s", group, what)
	default:
		return ""
	}
}
