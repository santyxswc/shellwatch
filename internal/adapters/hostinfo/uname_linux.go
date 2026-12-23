/*
 * @file uname_linux.go
 * @brief The uname system call.
 * @author Santiago Caicedo
 */

package hostinfo

import "golang.org/x/sys/unix"

// uname returns the hardware name and the kernel release.
func uname() (machine, release string, err error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", "", err
	}
	return unix.ByteSliceToString(u.Machine[:]), unix.ByteSliceToString(u.Release[:]), nil
}
