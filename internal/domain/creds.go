/*
 * @file creds.go
 * @brief The credentials of a process, who it is to the kernel and what it may do, and the event that says they grew.
 * @author Santiago Caicedo
 */

package domain

import (
	"fmt"
	"math/bits"
)

// ModeSetUID is the set-user-ID bit of a file mode: a program that has it
// runs as the user that owns the file.
const ModeSetUID = 0o4000

// Capability is one of the privileges the kernel splits those of root into,
// by the number the kernel gives it.
type Capability uint8

// The capabilities the rules ask about by name.
const (
	// CapChown gives any file to any user.
	CapChown Capability = 0
	// CapDACOverride opens any file, and CapDACReadSearch reads any.
	CapDACOverride   Capability = 1
	CapDACReadSearch Capability = 2
	// CapFOwner changes the mode of any file.
	CapFOwner Capability = 3
	// CapSetGID lets a process take any group id.
	CapSetGID Capability = 6
	// CapSetUID lets a process take any user id.
	CapSetUID Capability = 7
	// CapSysModule loads code into the kernel.
	CapSysModule Capability = 16
	// CapSysRawIO reaches the memory and the disks of the machine directly.
	CapSysRawIO Capability = 17
	// CapSysPtrace controls any other process.
	CapSysPtrace Capability = 19
	// CapSysAdmin mounts file systems, among many other things.
	CapSysAdmin Capability = 21
	// CapMknod makes a file that is a disk.
	CapMknod Capability = 27
	// CapSetFCap gives capabilities to any file.
	CapSetFCap Capability = 31
)

// capNames are the names of the capabilities, by number, as capabilities(7)
// lists them.
var capNames = [...]string{
	"cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid",
	"cap_kill", "cap_setgid", "cap_setuid", "cap_setpcap", "cap_linux_immutable",
	"cap_net_bind_service", "cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock",
	"cap_ipc_owner", "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace",
	"cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice", "cap_sys_resource",
	"cap_sys_time", "cap_sys_tty_config", "cap_mknod", "cap_lease", "cap_audit_write",
	"cap_audit_control", "cap_setfcap", "cap_mac_override", "cap_mac_admin", "cap_syslog",
	"cap_wake_alarm", "cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf",
	"cap_checkpoint_restore",
}

// String returns the name of the capability, or its number when this build
// does not know it.
func (c Capability) String() string {
	if int(c) < len(capNames) {
		return capNames[c]
	}
	return fmt.Sprintf("cap_%d", uint8(c))
}

// CapSet is a set of capabilities, one bit for each.
type CapSet uint64

// Has reports whether the capability is in the set.
func (s CapSet) Has(c Capability) bool {
	return c < 64 && s&(1<<c) != 0
}

// Without returns the capabilities of the set that are not in other.
func (s CapSet) Without(other CapSet) CapSet {
	return s &^ other
}

// Len returns how many capabilities are in the set.
func (s CapSet) Len() int {
	return bits.OnesCount64(uint64(s))
}

// List returns the capabilities of the set, the lowest number first.
func (s CapSet) List() []Capability {
	list := make([]Capability, 0, s.Len())
	for rest := uint64(s); rest != 0; rest &= rest - 1 {
		list = append(list, Capability(bits.TrailingZeros64(rest))) //nolint:gosec // at most 63
	}
	return list
}

// Cred is one set of credentials of a process.
//
// The ids are those of the initial user namespace, where 0 is the root of the
// machine: a process that is root only inside a namespace of its own has
// another number here. The capabilities are of the user namespace the
// credentials belong to, and are worth nothing outside it.
type Cred struct {
	// UID, EUID, SUID and FSUID are the real, effective, saved and
	// filesystem user ids.
	UID, EUID, SUID, FSUID uint32
	// GID, EGID, SGID and FSGID are the same four for the group.
	GID, EGID, SGID, FSGID uint32
	// Effective is what the process may do now, and Permitted what it may
	// make effective. Inheritable and Ambient are what an execution keeps,
	// and Bounding the limit of what one can give.
	Effective, Permitted, Inheritable, Bounding, Ambient CapSet
	// UserNS is the inode number of the user namespace of the credentials
	// and UserNSLevel how deep it is: zero for the initial one.
	UserNS      uint32
	UserNSLevel uint32
	// MapsRoot is set when the root of the machine has an id in that
	// namespace. It always does in the initial one, and in one that an
	// ordinary user created it does not.
	MapsRoot bool
}

// Program is the file an execution takes privileges from. It is nearly always
// the image. It is not for a format registered with binfmt_misc, where the
// image is an interpreter and the privileges can be those of the file the
// interpreter is given, as when a program of another architecture runs under
// an emulator.
type Program struct {
	File FileID
	// Owner and Group are the uid and the gid the file belongs to, as its file
	// system has them, and Mode its type and permission bits.
	Owner, Group, Mode uint32
	// RunsAs is the effective user id the kernel gave to the execution on
	// account of the file. It is not Owner when the file has no set-user-ID
	// bit, when the mount ignores it, and when the mount maps ids.
	RunsAs uint32
	// DirOwner, DirGroup and DirMode are those of the directory the file is
	// in.
	DirOwner, DirGroup, DirMode uint32
}

// Creds is a process that was given credentials that hold more than the ones
// it had: a user id that became root, a capability it was not permitted, or a
// user namespace less deep than its own.
// It is captured in the one function the kernel changes credentials through,
// before the change, with both sets read at the same instant.
//
// A change that gives something up, or nothing that matters here, is not
// reported. One that nobody made is, whatever it gives: see Found.
type Creds struct {
	// Process is the process as it was just before the change. Inside the
	// execution of a program its image is already the new one.
	Process
	// Old and New are the credentials before and after.
	Old, New Cred
	// InExec is set when the new credentials are the ones the execution of a
	// program prepared, and Program is that program. A process that is given
	// others while it is executing one is not in this case.
	InExec  bool
	Program Program
	// ProgramPath is where the program is, in the form of Code.Path. It is
	// empty when the image of the process is not that program.
	ProgramPath          string
	ProgramPathTruncated bool
	// ProgramUnknown is set when the sensor could not note down which program
	// it was, because the kernel had no memory for the note or skipped the
	// hook. Program is empty then.
	ProgramUnknown bool
	// Found is set when nobody installed the new credentials: the process
	// was found to have others than the last ones it was given, when it
	// created a process, ended, or was given more. Old is what was installed
	// and New what was found. InPlace is set when they are the same object
	// of the kernel with other contents. When they are another one, InExec
	// and Program say whether it is the one that the last execution of the
	// process prepared, whose installation was then missed.
	Found   bool
	InPlace bool
}

// Gained returns the capabilities of the machine that the new credentials
// hold and the old ones were not permitted.
//
// Capabilities are of a user namespace, and in one of its own a process has
// them all for the asking. Those are not the machine's, whether they are the
// new ones, which then gain nothing, or the old ones, which then count for
// nothing.
func (c *Creds) Gained() CapSet {
	if c.New.UserNSLevel != 0 {
		return 0
	}
	got := c.New.Effective | c.New.Permitted
	if c.Old.UserNSLevel != 0 {
		return got
	}
	return got.Without(c.Old.Permitted)
}
