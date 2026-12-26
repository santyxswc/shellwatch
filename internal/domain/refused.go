/*
 * @file refused.go
 * @brief An execution that the sensor did not let happen: who asked for it, for which file, and why.
 * @author Santiago Caicedo
 */

package domain

// Refused is a process that asked for the execution of a file and was told no.
// It comes only from a sensor that was started to refuse, and it is sent from
// the point where the kernel asks whether the execution may go on.
//
// The execution never happened, so there is no event of it. The process is
// still what it was: it runs the program that asked, and what it does with the
// error is its own business.
//
// Filename, Name and Asker are bytes chosen by the watched system: they may not
// be valid UTF-8 and must be escaped before they reach a terminal.
type Refused struct {
	// Process is the process that asked, as it was at that instant. Its
	// descriptors are the ones the refusal was decided on.
	Process
	// File identifies the file that was not run. For a script whose
	// interpreter is a shell it is the interpreter: the kernel asks about
	// each of the two.
	File FileID
	// FileLayer is, when the file is on an overlay, the file of the layer
	// that the overlay shows.
	FileLayer FileID
	// FileSize is the size of the file in bytes, FileOwner and FileGroup the
	// user and the group id it belongs to, and FileMode its mode bits.
	FileSize  uint64
	FileOwner uint32
	FileGroup uint32
	FileMode  uint32
	// Filename is the path as it was given to execve. For a script it is the
	// script. FilenameTruncated is set when it did not fit in the record.
	Filename          string
	FilenameTruncated bool
	// Name is the name that the file has in its directory, and Asker the name
	// of the file that the process runs.
	Name  string
	Asker string
	// ByFile is set when the file is named like a shell or a script
	// interpreter, and ByAsker when the program that asked is. At least one
	// is.
	ByFile  bool
	ByAsker bool
}
