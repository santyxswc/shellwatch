//go:build linux

/*
 * @file private_linux.go
 * @brief Reads a configuration file after checking, on the open file, who may write to it.
 * @author Santiago Caicedo
 */

package config

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// readPrivate reads a file that only its owner may write to, when the owner is
// one of owners. The checks are made on the open file, so what is checked is
// what is read.
func readPrivate(path string, owners []uint32) ([]byte, error) {
	// O_NOFOLLOW: a link in the last component is refused instead of followed.
	// O_NONBLOCK: opening a FIFO someone put there must not hang the sensor.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%s is a symbolic link; give the path of the file itself", path)
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path) //nolint:gosec // a descriptor that was just opened is not negative
	defer f.Close()                    //nolint:errcheck // read-only file

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	owned := false
	for _, uid := range owners {
		owned = owned || st.Uid == uid
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, fmt.Errorf("%s is not a regular file", path)
	case !owned:
		return nil, fmt.Errorf("%s belongs to uid %d; it must belong to root or to the user the sensor runs as", path, st.Uid)
	case st.Mode&groupOrOtherWrite != 0:
		return nil, fmt.Errorf("%s can be written by its group or by everyone (mode %04o); only its owner may write to it", path, st.Mode&0o7777)
	case st.Size > maxFileBytes:
		return nil, fmt.Errorf("%s is %d bytes; the limit is %d", path, st.Size, maxFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, &os.PathError{Op: "read", Path: path, Err: err}
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFileBytes)
	}
	return data, nil
}
