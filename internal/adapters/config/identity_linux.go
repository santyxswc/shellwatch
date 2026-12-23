//go:build linux

/*
 * @file identity_linux.go
 * @brief Asks the kernel for the identity of a file: statx for the inode and the mount, the list of mounts for the device.
 * @author Santiago Caicedo
 */

package config

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// mountinfoPath lists the mounts this process sees, each with the device of
// its filesystem.
const mountinfoPath = "/proc/self/mountinfo"

// Resolve returns the identity of the file at path, following symbolic links.
//
// The device is not the one stat returns. The kernel programs report the
// device of the superblock of the filesystem, and on overlayfs and btrfs stat
// gives another number for the same file. The device of the superblock is the
// one the list of mounts shows, so the mount of the file is asked for with
// statx and looked up there.
func Resolve(path string) (Identity, error) {
	var st unix.Statx_t
	const want = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_INO | unix.STATX_MNT_ID
	if err := unix.Statx(unix.AT_FDCWD, path, 0, want, &st); err != nil {
		return Identity{}, &os.PathError{Op: "statx", Path: path, Err: err}
	}
	if st.Mask&want != want {
		return Identity{}, fmt.Errorf("statx %s: the kernel did not say everything that was asked (mask %#x)", path, st.Mask)
	}
	f, err := os.Open(mountinfoPath)
	if err != nil {
		return Identity{}, err
	}
	defer f.Close() //nolint:errcheck // read-only file
	dev, err := mountDevice(f, st.Mnt_id)
	if err != nil {
		return Identity{}, fmt.Errorf("%s: %w", path, err)
	}
	return Identity{
		File:  domain.FileID{Dev: dev, Ino: st.Ino},
		Owner: st.Uid,
		Mode:  uint32(st.Mode),
	}, nil
}
