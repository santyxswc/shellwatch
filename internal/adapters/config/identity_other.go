//go:build !linux

/*
 * @file identity_other.go
 * @brief Stand-in for systems other than Linux, so that the rest of the program builds there.
 * @author Santiago Caicedo
 */

package config

// Resolve fails: the identity it looks for is the one the Linux kernel gives.
func Resolve(string) (Identity, error) {
	return Identity{}, errNotLinux
}

// readPrivate fails: the checks it makes are written for Linux.
func readPrivate(string, []uint32) ([]byte, error) {
	return nil, errNotLinux
}
