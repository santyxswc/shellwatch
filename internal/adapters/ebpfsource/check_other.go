//go:build !(linux && (amd64 || arm64))

/*
 * @file check_other.go
 * @brief Stand-in for the load check on platforms the kernel programs are not built for.
 * @author Santiago Caicedo
 */

package ebpfsource

// Check always fails with ErrUnsupported on this platform.
func Check() error {
	return ErrUnsupported
}

// CheckBlock always fails with ErrUnsupported on this platform.
func CheckBlock() error {
	return ErrUnsupported
}
