//go:build !linux

/*
 * @file notify_other.go
 * @brief Stand-in for systems without systemd.
 * @author Santiago Caicedo
 */

// Package systemd talks to the service manager that started the process, if
// there is one.
package systemd

// Ready does nothing on this platform.
func Ready() error {
	return nil
}
