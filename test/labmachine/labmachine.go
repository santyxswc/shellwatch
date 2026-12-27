//go:build linux

/*
 * @file labmachine.go
 * @brief A tree of directories with an /etc of its own, which the tests give the sensor as the root directory of the
 *        machine, so that no test changes the accounts of the machine it runs on.
 * @author Santiago Caicedo
 */

// Package labmachine makes a root directory for the tests that change the
// files of the accounts. The sensor looks for /etc in the root directory of
// one process. The tests start a process whose root is the tree, and tell the
// sensor to use that one. What they change is under the tree, and the /etc of
// the machine is never touched.
package labmachine

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/test/labmodule"
)

// holdEnv names the directory that a copy of the test binary takes as its
// root and then stays in. See Hold.
const holdEnv = "SHELLWATCH_LAB_MACHINE"

// The files of the accounts of a new tree. Nobody can log in with them.
var accounts = []struct {
	name    string
	mode    fs.FileMode
	content string
}{
	{"passwd", 0o644, "root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534:Nobody:/:/usr/bin/nologin\nalice:x:1000:1000::/home/alice:/bin/sh\n"},
	{"shadow", 0o600, "root:!:19000::::::\nnobody:!*:19000::::::\nalice:!:19000:0:99999:7:::\n"},
	{"group", 0o644, "root:x:0:\nwheel:x:998:\nnobody:x:65534:\nalice:x:1000:\n"},
	{"gshadow", 0o600, "root:::\nwheel:!::\nnobody:!::\nalice:!::\n"},
	{"sudoers", 0o440, "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"},
	{"sudoers.d/admins", 0o440, "%wheel ALL=(ALL:ALL) ALL\n"},
}

// Machine is a tree with an /etc of its own, and the process that has it as
// its root directory.
type Machine struct {
	// Root is the directory that stands for the root of the machine.
	Root string

	// dir is the directory that the tree is in, and where its /etc is kept
	// as it was when System ended.
	dir string

	holder *exec.Cmd
	stdin  io.Closer
	// mounts are what System mounted, in the order it did.
	mounts []string
}

// Hold makes this process the one that has a tree as its root directory, when
// it was started for that: it takes the root and waits until its standard
// input is closed. A test binary that uses New calls it first thing in
// TestMain. It returns at once in every other process.
func Hold() {
	root := os.Getenv(holdEnv)
	if root == "" {
		return
	}
	if err := unix.Chroot(root); err != nil {
		fmt.Fprintln(os.Stderr, "take the root directory of the tree:", err)
		os.Exit(1)
	}
	if err := os.Chdir("/"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("held")
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// New makes the tree in dir, which must be an empty directory of root, and
// starts the process that holds it. The tree has etc and etc/sudoers.d, with
// the files of the accounts in them. The caller must Close it.
func New(dir string) (*Machine, error) {
	m := &Machine{Root: filepath.Join(dir, "root"), dir: dir}
	for _, d := range []string{dir, m.Root} {
		if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // a root directory is open to everybody
			return nil, err
		}
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // as above
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Join(m.Etc(), "sudoers.d"), 0o755); err != nil { //nolint:gosec // as /etc is
		return nil, err
	}
	if err := os.Chmod(filepath.Join(m.Etc(), "sudoers.d"), 0o750); err != nil { //nolint:gosec // as the real one is
		return nil, err
	}
	for _, f := range accounts {
		file := filepath.Join(m.Etc(), f.name)
		if err := os.WriteFile(file, []byte(f.content), f.mode); err != nil {
			return nil, err
		}
		// Whatever the mask of the process is.
		if err := os.Chmod(file, f.mode); err != nil {
			return nil, err
		}
	}

	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	m.holder = exec.Command(self) //nolint:gosec // this same program
	m.holder.Env = append(os.Environ(), holdEnv+"="+m.Root)
	m.holder.Stderr = os.Stderr
	stdin, err := m.holder.StdinPipe()
	if err != nil {
		return nil, err
	}
	m.stdin = stdin
	out, err := m.holder.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := m.holder.Start(); err != nil {
		return nil, fmt.Errorf("start the process that holds the tree: %w", err)
	}
	// It says so once the tree is its root.
	word := make([]byte, len("held\n"))
	if _, err := io.ReadFull(out, word); err != nil {
		_ = m.Close()
		return nil, fmt.Errorf("the process that holds the tree did not take it: %w", err)
	}
	return m, nil
}

// PID returns the process whose root directory is the tree. It is what the
// sensor is told.
func (m *Machine) PID() uint32 {
	return uint32(m.holder.Process.Pid) //nolint:gosec // a pid is not negative
}

// Etc returns the directory that stands for /etc of the machine.
func (m *Machine) Etc() string {
	return filepath.Join(m.Root, "etc")
}

// kept are the names of /etc that the tree has of its own, and that System
// does not copy.
var kept = []string{"passwd", "shadow", "group", "gshadow", "sudoers", "sudoers.d", "doas.conf", "mtab"}

// System gives the tree the programs of the machine, so that its real tools
// can run with the tree as their root: useradd, passwd, visudo. It mounts /usr
// and /dev there, read-only, and a /proc, links what the root has as links,
// and copies the rest of /etc that can be read.
//
// It works only inside the throwaway virtual machines of the tests, and fails
// with labmodule.ErrNotAThrowawayVM anywhere else. Whoever removes the tree
// while /usr is mounted in it would otherwise be removing /usr.
func (m *Machine) System() error {
	if err := labmodule.Throwaway(); err != nil {
		return err
	}
	for _, name := range []string{"bin", "sbin", "lib", "lib64"} {
		target, err := os.Readlink("/" + name)
		if err != nil {
			continue
		}
		if err := os.Symlink(target, filepath.Join(m.Root, name)); err != nil {
			return err
		}
	}
	for _, dir := range []string{"usr", "dev", "proc", "run", "tmp", "root", "home/alice", "var/lib", "var/log", "var/tmp"} {
		if err := os.MkdirAll(filepath.Join(m.Root, dir), 0o755); err != nil { //nolint:gosec // as on any system
			return err
		}
	}
	if err := os.Chown(filepath.Join(m.Root, "home/alice"), 1000, 1000); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(m.Root, "tmp"), 0o777|os.ModeSticky); err != nil { //nolint:gosec // as /tmp is
		return err
	}
	for _, dir := range []string{"usr", "dev"} {
		at := filepath.Join(m.Root, dir)
		// Not what is mounted below it: this mount alone can be made read-only.
		if err := unix.Mount("/"+dir, at, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("mount /%s in the tree: %w", dir, err)
		}
		m.mounts = append(m.mounts, at)
		// Taking it away later must not take the real one away with it.
		if err := unix.Mount("", at, "", unix.MS_PRIVATE, ""); err != nil {
			return fmt.Errorf("make /%s of the tree a mount of its own: %w", dir, err)
		}
		// Read-only, and with the set-user-ID bits that the root of the
		// virtual machine is mounted without: passwd and su need theirs.
		if err := unix.Mount("", at, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
			return fmt.Errorf("make /%s of the tree read-only: %w", dir, err)
		}
	}
	at := filepath.Join(m.Root, "proc")
	if err := unix.Mount("proc", at, "proc", 0, ""); err != nil {
		return fmt.Errorf("mount /proc in the tree: %w", err)
	}
	m.mounts = append(m.mounts, at)
	if err := copyReadable("/etc", m.Etc()); err != nil {
		return err
	}
	return copyTree(m.Etc(), m.kept())
}

// kept returns where the /etc of the tree is kept as System left it.
func (m *Machine) kept() string {
	return filepath.Join(m.dir, "etc.kept")
}

// Reset puts the /etc of the tree back as System left it. A new directory is
// made next to the tree and given the name, so nothing in /etc is changed
// file by file, and the sensor has nothing to report about it.
func (m *Machine) Reset() error {
	next, old := filepath.Join(m.dir, "etc.next"), filepath.Join(m.dir, "etc.old")
	if err := copyTree(m.kept(), next); err != nil {
		return err
	}
	if err := os.Rename(m.Etc(), old); err != nil {
		return err
	}
	if err := os.Rename(next, m.Etc()); err != nil {
		return err
	}
	return os.RemoveAll(old)
}

// copyTree copies a directory of root with everything in it, and keeps the
// modes and the links.
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := os.Mkdir(target, 0o700); err != nil {
				return err
			}
		case d.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target) //nolint:gosec // a tree of root that nobody else writes to
		case d.Type().IsRegular():
			data, err := os.ReadFile(path) //nolint:gosec // a file of the tree
			if err != nil {
				return err
			}
			if err := os.WriteFile(target, data, 0o600); err != nil { //nolint:gosec // as above
				return err
			}
		default:
			return nil
		}
		return os.Chmod(target, info.Mode().Perm())
	})
}

// left are the names of /etc that no tool of the accounts reads and that can
// be very large: the directory that a new home is copied from.
var left = []string{"skel"}

// largest is the size of the largest file of /etc that is copied. The tree is
// in the memory of the virtual machine, and a configuration file is small.
const largest = 4 << 20

// copyReadable copies what is in a directory and can be read into another,
// leaving out the files of the accounts, the directories that no tool of the
// accounts reads and the files that are too large to be configuration. What
// cannot be read is skipped: the virtual machine sees the files of its host as
// an ordinary user does.
func copyReadable(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(from, path)
		if err != nil || rel == "." {
			return nil //nolint:nilerr // a directory that cannot be read is skipped
		}
		if slices.Contains(kept, rel) || slices.Contains(left, rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		target := filepath.Join(to, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o755) //nolint:gosec // as the directories of /etc are
		case d.Type()&fs.ModeSymlink != 0:
			if link, err := os.Readlink(path); err == nil {
				_ = os.Symlink(link, target) //nolint:gosec // a tree of root that nobody else writes to
			}
		case d.Type().IsRegular():
			if info, err := d.Info(); err != nil || info.Size() > largest {
				return nil //nolint:nilerr // a file that cannot be read is skipped
			}
			if data, err := os.ReadFile(path); err == nil { //nolint:gosec // a file of /etc
				_ = os.WriteFile(target, data, 0o644) //nolint:gosec // as the files of /etc are
			}
		}
		return nil
	})
}

// Command returns a command that runs with the tree as its root directory.
// The program is looked for inside the tree, so System must have been called.
func (m *Machine) Command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...) //nolint:gosec // a program that a test names
	cmd.Path = name
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: m.Root}
	return cmd
}

// Close ends the process that holds the tree and takes away what System
// mounted. The directory is left for the caller to remove, and Close fails if
// something is still mounted in it.
func (m *Machine) Close() error {
	var errs []error
	if m.stdin != nil {
		_ = m.stdin.Close()
	}
	if m.holder != nil && m.holder.Process != nil {
		_ = m.holder.Process.Kill()
		_ = m.holder.Wait()
	}
	for _, at := range slices.Backward(m.mounts) {
		if err := unix.Unmount(at, unix.MNT_DETACH); err != nil {
			errs = append(errs, fmt.Errorf("unmount %s: %w", at, err))
		}
	}
	m.mounts = nil
	return errors.Join(errs...)
}
