/*
 * @file unearned.go
 * @brief The detection of a privilege the kernel would not have given: a process that became root, or took capabilities, with no path to them in its old credentials.
 * @author Santiago Caicedo
 */

package detect

import (
	"fmt"
	"strings"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// maxCapsNamed bounds how many capabilities a reason names one by one.
const maxCapsNamed = 6

// unearned checks P1 on a change of credentials: did the old credentials
// allow what the new ones hold.
//
// The kernel lets a process become root in three ways, and only three. It may
// hold CAP_SETUID, in a user namespace where the root of the machine has an
// id. One of its real, effective and saved user ids may be root already, and
// then it may move that id around. Or it executes a program owned by root
// that has the set-user-ID bit, and the kernel gives the id itself.
// Capabilities are narrower still: outside the execution of a program they
// never grow past what was permitted. And a user namespace is left only for a
// deeper one.
//
// So nothing is listed here, no sudo, no su, no path of a program that may
// become root: they all go through one of those doors. An exploit that hands
// its process the credentials of root goes through none, and that is what is
// found. The check reads both sets of credentials as the kernel had them at
// one instant, and what the process is called does not enter into it.
func unearned(c *domain.Creds) (finding, bool) {
	var reasons []string

	if ids := becameRoot(c); len(ids) > 0 && !mayBecomeRoot(c) {
		reasons = append(reasons,
			fmt.Sprintf("%s became 0, the root of the machine", idList(ids)),
			"nothing it had allowed that: none of its user ids was 0, "+whyNotSetUID(&c.Old)+", and it was not executing a set-user-ID program of root",
		)
	}
	if c.New.UserNSLevel < c.Old.UserNSLevel {
		reasons = append(reasons,
			fmt.Sprintf("it left its user namespace, %d deep, for one that is %d deep", c.Old.UserNSLevel, c.New.UserNSLevel),
			"a process may only enter a user namespace below its own",
		)
	} else if extra := c.Gained(); extra != 0 && !c.InExec {
		reasons = append(reasons,
			"it holds capabilities it was not permitted: "+capList(extra),
			"capabilities grow only when a program is executed, and none was",
		)
	}
	if len(reasons) == 0 {
		return finding{}, false
	}
	return finding{rule: UnearnedPrivilege, severity: SeverityCritical, reasons: reasons}, true
}

// userID is one of the user ids of a process, with the name it is known by.
type userID struct {
	name     string
	old, new uint32
}

// becameRoot returns the user ids of a process that were not root and are
// going to be.
func becameRoot(c *domain.Creds) []userID {
	all := []userID{
		{"real", c.Old.UID, c.New.UID},
		{"effective", c.Old.EUID, c.New.EUID},
		{"saved", c.Old.SUID, c.New.SUID},
		{"filesystem", c.Old.FSUID, c.New.FSUID},
	}
	var got []userID
	for _, id := range all {
		if id.old != 0 && id.new == 0 {
			got = append(got, id)
		}
	}
	return got
}

// mayBecomeRoot reports whether the old credentials of a process allow its
// user ids to become root, by the rules the kernel itself applies.
func mayBecomeRoot(c *domain.Creds) bool {
	// With CAP_SETUID any id may be taken that the user namespace knows. In
	// one that an ordinary user made for itself, the process has the
	// capability and the root of the machine is not among the ids. Exploits
	// often start there, since it opens more of the kernel to them.
	if c.Old.Effective.Has(domain.CapSetUID) && c.Old.MapsRoot {
		return true
	}
	// An id that is already held may be moved to the others: a program that
	// gave up root for a while and kept it as its saved id takes it back.
	if c.Old.UID == 0 || c.Old.EUID == 0 || c.Old.SUID == 0 {
		return true
	}
	// The execution of a set-user-ID program of root gives the effective,
	// saved and filesystem ids of root. The real id stays what it was. Whose
	// the program is depends on the mount it was reached through, so what
	// counts is the user the kernel ran it as and not the owner on disk.
	if !c.InExec || c.New.UID != c.Old.UID {
		return false
	}
	return c.ProgramUnknown || c.Program.Mode&domain.ModeSetUID != 0 && c.Program.RunsAs == 0
}

// whyNotSetUID says why CAP_SETUID did not allow a process to become root.
func whyNotSetUID(old *domain.Cred) string {
	if old.Effective.Has(domain.CapSetUID) {
		return "it held CAP_SETUID only in a user namespace where that root has no id"
	}
	return "it did not hold CAP_SETUID"
}

// idList names user ids in words: "the effective and saved user ids".
func idList(ids []userID) string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id.name
	}
	if len(names) == 1 {
		return "the " + names[0] + " user id"
	}
	return "the " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] + " user ids"
}

// capList names the capabilities of a set, or counts them when they are many.
func capList(set domain.CapSet) string {
	list := set.List()
	if len(list) > maxCapsNamed {
		return fmt.Sprintf("%d of them", len(list))
	}
	names := make([]string, len(list))
	for i, c := range list {
		names[i] = c.String()
	}
	return strings.Join(names, ", ")
}
