/*
 * @file account.go
 * @brief A change to a file that says who may log in to the machine or who may become root, and the list of those files.
 * @author Santiago Caicedo
 */

package domain

import "strings"

// AccountDir is one of the two directories that the kernel side watches.
type AccountDir uint8

// The directories, as the kernel side numbers them.
const (
	// DirEtc is /etc of the machine: the directory called etc in the root
	// directory of its first process.
	DirEtc AccountDir = 1
	// DirSudoers is /etc/sudoers.d of the machine.
	DirSudoers AccountDir = 2
)

// Path returns where the directory is on the machine, or nothing for one that
// is not known.
func (d AccountDir) Path() string {
	switch d {
	case DirEtc:
		return "/etc"
	case DirSudoers:
		return "/etc/sudoers.d"
	default:
		return ""
	}
}

// AccountHow is the way a file was changed.
type AccountHow uint8

// The ways, as the kernel side numbers them.
const (
	// AccountOpened is a file that was opened to be written, told as it is
	// opened: the open made the file, or it was only to write.
	AccountOpened AccountHow = 1
	// AccountWritten is a file that was opened to be read and written, and
	// was found changed when it was closed, or was mapped so that what is
	// written to memory goes to it.
	AccountWritten AccountHow = 2
	// AccountCut is a file that was cut to a length by its path.
	AccountCut AccountHow = 3
	// AccountRenamed is a name that was given to another file, which had
	// another name until then.
	AccountRenamed AccountHow = 4
	// AccountLinked is a name that was given to a file that keeps the one it
	// had: a hard link.
	AccountLinked AccountHow = 5
	// AccountSymlinked is a symbolic link that was made with the name.
	AccountSymlinked AccountHow = 6
	// AccountLinkedOut is a file that was given one more name, outside the
	// watched directories.
	AccountLinkedOut AccountHow = 7
)

// accountHowNames are the words for each way, in the output and in the
// recordings.
var accountHowNames = map[AccountHow]string{
	AccountOpened:    "opened",
	AccountWritten:   "written",
	AccountCut:       "cut",
	AccountRenamed:   "renamed",
	AccountLinked:    "linked",
	AccountSymlinked: "symlinked",
	AccountLinkedOut: "linked-out",
}

// String returns the word for the way, or nothing for one that is not known.
func (h AccountHow) String() string {
	return accountHowNames[h]
}

// ParseAccountHow is the inverse of AccountHow.String.
func ParseAccountHow(word string) (AccountHow, bool) {
	for h, w := range accountHowNames {
		if w == word {
			return h, true
		}
	}
	return 0, false
}

// AccountRole is what a file is to the accounts of the machine.
type AccountRole uint8

// The roles.
const (
	// NotAccount is every other file of the two directories.
	NotAccount AccountRole = iota
	// Accounts is a file that says who the users and the groups are, and
	// how they prove it. The system has a lock for these four.
	Accounts
	// Elevation is a file that says who may become root, and how.
	Elevation
	// AccountLock is the lock that the tools of the system take before they
	// change a file of the accounts.
	AccountLock
)

// The files, by the name they have in /etc. This is the only list: the kernel
// side reports every change in the two directories, and what is not here is
// dropped.
//
// passwd, shadow, group and gshadow are what login, su, sshd and every other
// program ask who a user is. sudoers, everything in sudoers.d, and doas.conf
// are what sudo and doas ask who may become root.
var accountFiles = map[string]AccountRole{
	"passwd":    Accounts,
	"shadow":    Accounts,
	"group":     Accounts,
	"gshadow":   Accounts,
	"sudoers":   Elevation,
	"sudoers.d": Elevation,
	"doas.conf": Elevation,
}

// passwordLock is the file that lckpwdf(3) and systemd lock before they change
// a file of the accounts.
const passwordLock = ".pwd.lock"

// AccountChange is a change to a file of /etc or of /etc/sudoers.d of the
// machine. The kernel side reports every one. Role says whether the file is
// one of the accounts.
//
// Name and Other are chosen by whoever made the files: they may not be valid
// UTF-8 and must be escaped before they reach a terminal.
type AccountChange struct {
	// Process is the process that did it. For AccountWritten it is the one
	// that opened the file, as it was then: it may have ended since, and it
	// may have handed the descriptor to another one.
	Process
	// Dir is the directory and Name the name of the file in it. The name is
	// cut at 63 bytes, and NameTruncated says so.
	Dir           AccountDir
	Name          string
	NameTruncated bool
	// How is the way it was changed.
	How AccountHow
	// Created is set when the open made the file, and WriteOnly when it was
	// only to write. Both are of the open. Mapped is set when the file was
	// mapped to be written through memory: the process is then the one that
	// mapped it.
	Created   bool
	WriteOnly bool
	Mapped    bool
	// Other is the name that the file had before a rename, the name that a
	// link gave it, or where a symbolic link leads. OtherHere is set when
	// that name is in the same directory.
	Other          string
	OtherTruncated bool
	OtherHere      bool
	// File identifies the file that has the name, or is about to. Owner and
	// Group are the user and the group id it belongs to, Mode its mode bits,
	// Links how many names it has and Size its length. All are zero for a
	// symbolic link.
	File  FileID
	Owner uint32
	Group uint32
	Mode  uint32
	Links uint32
	Size  uint64
}

// Path returns where the file is on the machine. A name that was cut gives a
// path that is cut too.
func (c *AccountChange) Path() string {
	return c.Dir.Path() + "/" + c.Name
}

// Role says what the file that changed is to the accounts.
//
// sudo reads every file of sudoers.d but the ones whose name has a dot in it
// or ends in a tilde. Packages and editors use those names for the file they
// are still writing. Such a file counts only when it has another name too: the
// other one may be read.
func (c *AccountChange) Role() AccountRole {
	return roleOf(c.Dir, c.Name, c.Links, c.NameTruncated)
}

// OtherRole says what the other name of a link or of a rename is to the
// accounts, when it is in the same directory.
func (c *AccountChange) OtherRole() AccountRole {
	if !c.OtherHere || c.How == AccountSymlinked {
		return NotAccount
	}
	return roleOf(c.Dir, c.Other, 1, c.OtherTruncated)
}

// roleOf says what a name in a directory is to the accounts.
func roleOf(dir AccountDir, name string, links uint32, cut bool) AccountRole {
	switch dir {
	case DirEtc:
		if name == passwordLock {
			return AccountLock
		}
		if base, ok := strings.CutSuffix(name, ".lock"); ok && accountFiles[base] == Accounts {
			return AccountLock
		}
		return accountFiles[name]
	case DirSudoers:
		skipped := strings.Contains(name, ".") || strings.HasSuffix(name, "~")
		if skipped && !cut && links <= 1 {
			return NotAccount
		}
		return Elevation
	default:
		return NotAccount
	}
}
