//go:build !linux

/*
 * @file privilege_other.go
 * @brief Stand-in for systems that have no capabilities.
 * @author Santiago Caicedo
 */

// Package privilege gives up privileges that are not needed any more.
package privilege

import "errors"

// Keep always fails with errors.ErrUnsupported on this platform.
func Keep(...int) error {
	return errors.ErrUnsupported
}
