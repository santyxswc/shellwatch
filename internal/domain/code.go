/*
 * @file code.go
 * @brief The code that a process runs with privileges it was given: which file it comes from and who controls that file.
 * @author Santiago Caicedo
 */

package domain

// Bits of the mode of a file that let somebody other than its owner write to
// it.
const (
	// ModeWorldWritable lets every user.
	ModeWorldWritable uint32 = 0o002
	// ModeGroupWritable lets the users of the group of the file.
	ModeGroupWritable uint32 = 0o020
)

// Code is a file that a process is about to run: a program or a script that it
// executes, or a file that it maps as code, which is how the dynamic loader and
// the libraries get into it.
//
// It is reported only for a process that has privileges because the execution
// of a program gave them to it, or because the kernel started it, and only when
// somebody other than root controls the file. It is reported once for each process and file, before any of the
// code runs.
type Code struct {
	// Process is the process as it was just before the file was mapped, or its
	// execution asked for.
	Process
	// File identifies the file, Owner and Group are the user and the group id
	// it belongs to, and Mode its mode bits.
	File  FileID
	Owner uint32
	Group uint32
	Mode  uint32
	// Path is where the file is, in the mount namespace it was reached
	// through. When it did not fit PathTruncated is set, and Path has no slash
	// at the beginning: only the last directories are there, or a name is cut.
	// It is for display: the names are chosen by whoever owns the directories.
	Path          string
	PathTruncated bool
	// Giver is the program whose execution gave the process its privileges.
	// It is not always the one that the process runs, which can be another
	// one that the first executed. For a process that was already running when
	// the sensor started it is the program that it ran then. It is empty when
	// Helper is set.
	Giver Program
	// Helper is set when nobody gave the process anything: the kernel created
	// it to run this program by itself, and it has been root from the start.
	Helper bool
	// Executed is set when the process asks for the execution of the file, a
	// program or a script. Process is then what it was before that, and the
	// execution may still fail.
	Executed bool
	// InExec is set when it is the kernel that maps the file, because it is
	// the program that the process is executing, or the loader of that one.
	// Process already runs the new program, and the event of that execution
	// comes after this one.
	InExec bool
}
