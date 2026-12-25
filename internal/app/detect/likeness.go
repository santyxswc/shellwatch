/*
 * @file likeness.go
 * @brief Tells a copy of a shell under another name, by the size of its file.
 * @author Santiago Caicedo
 */

package detect

import "github.com/santyxswc/shellwatch/internal/domain"

// maxSizes bounds how many sizes are remembered. A machine has a few shells
// and interpreters, and each image of a container brings its own.
const maxSizes = 512

// shellSizes are the sizes of the shells and interpreters that were seen to
// run, each with the name of the first one that had it.
//
// The name of a program is the cheapest thing to change about it: cp sh worker.
// The copy has the same number of bytes, and two programs that are not the same
// seldom do. It is a hint, as the name is, and it is used for one thing: which
// processes the kernel is asked about. Another program that happens to have
// the size of a shell costs a question and raises nothing by it.
//
// Whoever adds one byte to the copy is not recognised.
type shellSizes map[uint64]string

// learn remembers the size of what a process runs when it is named like a shell
// or an interpreter. Only a file that nobody but root can change teaches
// something: a user could otherwise fill the memory with files of their own.
func (s shellSizes) learn(p *domain.Process, program string) {
	name, ok := interpreter(program)
	if !ok || p.ExeSize == 0 || !OnlyRootWrites(p.ExeOwner, p.ExeMode) || len(s) >= maxSizes {
		return
	}
	if _, known := s[p.ExeSize]; !known {
		s[p.ExeSize] = name
	}
}

// like returns the name of the shell or interpreter that has the size of what
// a process runs, when the process runs it under a name that says nothing.
func (s shellSizes) like(p *domain.Process, program string) (string, bool) {
	if _, ok := interpreter(program); ok || p.KernelThread || p.ExeSize == 0 {
		return "", false
	}
	name, ok := s[p.ExeSize]
	return name, ok
}
