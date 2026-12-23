/*
 * @file helpers.go
 * @brief The programs that the kernel is set up to start by itself.
 * @author Santiago Caicedo
 */

package domain

// Helpers are the paths of the programs that the kernel starts by itself, as
// root, when it needs something done outside: load a module, or take the memory
// of a program that crashed. Each is a string in the memory of the kernel, and
// they are read when the sensor starts.
type Helpers struct {
	Paths []string
}
