/*
 * @file tampered.go
 * @brief The detection of credentials that were written over: a process that has other ones than the last that the kernel installed on it.
 * @author Santiago Caicedo
 */

package detect

import (
	"strings"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// tampered checks P2 on credentials that were found changed.
//
// The kernel never changes credentials once they are installed. Many threads
// may share them and read them without a lock, so a change is always a new
// object, and it is installed by one function that the sensor follows. A
// process whose credentials say something else than the last ones installed
// on it had them written over in kernel memory. An exploit that can write
// there does just that, and calls no function that could be watched.
//
// When the object is the same one and its contents are not, there is no other
// explanation, whatever the new contents are. When it is another object there
// is one: the sensor missed an installation. Then the change is judged as if
// it had been one, by the rules of unearned. What an execution prepared is
// told apart here too, by the object and not by the program that the process
// runs: one with the set-user-ID bit gives nothing on a file system mounted
// without it.
func tampered(c *domain.Creds) (finding, bool) {
	if c.InPlace {
		return finding{rule: TamperedCredentials, severity: SeverityCritical, reasons: []string{
			"its credentials were written over in kernel memory; not the same: " + differences(c),
			"the kernel never changes credentials that are in use, it installs new ones",
		}}, true
	}

	f, ok := unearned(c)
	if !ok {
		return finding{}, false
	}
	f.rule = TamperedCredentials
	f.reasons = append([]string{
		"it has other credentials than the last ones the kernel installed on it; not the same: " + differences(c),
	}, f.reasons...)
	return f, true
}

// differences names what is not the same in two sets of credentials. The
// values are in the change that the alert carries.
func differences(c *domain.Creds) string {
	o, n := &c.Old, &c.New
	var parts []string
	for _, part := range []struct {
		name    string
		changed bool
	}{
		{"user ids", o.UID != n.UID || o.EUID != n.EUID || o.SUID != n.SUID || o.FSUID != n.FSUID},
		{"group ids", o.GID != n.GID || o.EGID != n.EGID || o.SGID != n.SGID || o.FSGID != n.FSGID},
		{"capabilities", o.Effective != n.Effective || o.Permitted != n.Permitted || o.Inheritable != n.Inheritable ||
			o.Bounding != n.Bounding || o.Ambient != n.Ambient},
		{"user namespace", o.UserNS != n.UserNS || o.UserNSLevel != n.UserNSLevel},
	} {
		if part.changed {
			parts = append(parts, part.name)
		}
	}
	return strings.Join(parts, ", ")
}
