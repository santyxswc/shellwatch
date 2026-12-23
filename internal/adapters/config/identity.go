/*
 * @file identity.go
 * @brief Finds the identity the kernel gives to the file at a path: device of its filesystem, inode, owner and mode.
 * @author Santiago Caicedo
 */

package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Identity is a file as the kernel programs report the image of a process.
type Identity struct {
	File  domain.FileID
	Owner uint32
	// Mode is the type and permission bits, as in the mode of stat.
	Mode uint32
}

// Bits of a file mode, the same on every system this builds for.
const (
	modeTypeMask      = 0o170000
	modeRegular       = 0o100000
	groupOrOtherWrite = 0o022
)

// errNotLinux is returned by what needs Linux when built for another system.
var errNotLinux = errors.New("exceptions need Linux")

// maxMountinfo bounds how much of the list of mounts is read.
const maxMountinfo = 16 << 20

// errNoMount means that the mount a file is on is not in the list of mounts.
var errNoMount = errors.New("its mount is not in the list of mounts")

// mountDevice returns the device of the mount with the given id in a list of
// mounts in the format of /proc/self/mountinfo, as the kernel encodes a
// device: the major number above twenty bits of minor number.
func mountDevice(mountinfo io.Reader, id uint64) (uint32, error) {
	sc := bufio.NewScanner(io.LimitReader(mountinfo, maxMountinfo))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	want := strconv.FormatUint(id, 10)
	for sc.Scan() {
		// "36 35 98:0 /mnt1 /mnt2 rw,noatime ...": mount id, parent id, device.
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || fields[0] != want {
			continue
		}
		major, minor, ok := strings.Cut(fields[2], ":")
		if !ok {
			return 0, fmt.Errorf("device %q of mount %d is not major:minor", fields[2], id)
		}
		ma, err := strconv.ParseUint(major, 10, 12)
		if err != nil {
			return 0, fmt.Errorf("device %q of mount %d: %w", fields[2], id, err)
		}
		mi, err := strconv.ParseUint(minor, 10, 20)
		if err != nil {
			return 0, fmt.Errorf("device %q of mount %d: %w", fields[2], id, err)
		}
		return uint32(ma<<20 | mi), nil //nolint:gosec // 12 and 20 bits, checked above
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("mount %d: %w", id, errNoMount)
}
