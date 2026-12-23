/*
 * @file holding.go
 * @brief A question to the kernel about who holds a file, and the answer it gives.
 * @author Santiago Caicedo
 */

package domain

// Open flags that say what a file was opened for, as the kernel numbers them.
const (
	accessMask  = 0o3
	accessRead  = 0o0
	accessWrite = 0o1
)

// Question asks the kernel who holds what at one instant. The events of a
// process tell what its standard descriptors are; they do not tell who is at
// the other end of a pipe, nor what else a process has open. Only the tables
// of open files know that, and they are read when a question is asked.
//
// A question that names nothing is answered with nothing. It is how the one
// who asks gets called back at a later time.
type Question struct {
	// NotBefore is the earliest reading of the boot clock at which the
	// question may be answered. Zero means as soon as possible.
	NotBefore uint64
	// Files are files whose holders are wanted: every process that has one of
	// them open, and every process that has open the file at its other end.
	Files []FileID
	// Procs are processes whose pipes and network sockets are wanted.
	Procs []ProcKey
}

// Holding is one open file of a process.
type Holding struct {
	// Proc is the process, and FD the number it knows the file by.
	Proc ProcKey
	FD   uint32
	Descriptor
	// Peer identifies the file at the other end, when the kernel ties two
	// files together: the socket a UNIX socket is connected to, and the
	// terminal side of the master of a pseudo-terminal. It is zero otherwise.
	// The two ends of a pipe are the same file and need none.
	Peer FileID
}

// Reads reports whether the file was opened to read from it.
func (h Holding) Reads() bool {
	return h.Flags&accessMask != accessWrite
}

// Writes reports whether the file was opened to write to it.
func (h Holding) Writes() bool {
	return h.Flags&accessMask != accessRead
}

// Holdings is the answer to a Question, as an event: what the tables of open
// files said at the instant of the event. A recording keeps the answers, so a
// replay does not have to ask.
type Holdings struct {
	// Files and Procs repeat the question that was asked.
	Files []FileID
	Procs []ProcKey
	// Held are the open files that were found, by process and then by number.
	Held []Holding
	// Truncated is set when the question or the answer was larger than the
	// sensor carries, so that what is here is not all there was.
	Truncated bool
}
