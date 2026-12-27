//go:build linux && (amd64 || arm64)

/*
 * @file labsetuid.go
 * @brief Builds and installs the programs of the lab that give root away: one that runs the code that its user
 *        chooses, and two that are where, or whose, they should not be. It works only inside the throwaway virtual
 *        machines of the tests and refuses to run anywhere else.
 * @author Santiago Caicedo
 */

// Package labsetuid installs a set-user-ID program with a bug: whoever runs it
// chooses a library that it loads, or a program that it executes, as root.
//
// Many programs of real systems had such a bug, each one its own, and a system
// with one of them cannot be asked of whoever runs the tests. How the choice
// is made changes from one to another. What happens then does not.
//
// Next to it are two copies of cat that nobody should have been able to make:
// what a bug of the kernel, or an intruder that was root once, leaves behind.
package labsetuid

import (
	_ "embed" // for the source of the program
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/test/labmodule"
)

//go:embed src/program.c
var source []byte

// Program is the program, installed, with the two copies of cat.
type Program struct {
	// Path is where it is. Every user can run it.
	Path string
	// Planted is a copy of cat of root with the set-user-ID bit, in a
	// directory of the user.
	Planted string
	// Capable is a copy of cat of the user that can read any file.
	Capable string
	dir     string
}

// Install builds the program and puts it, owned by root and with the
// set-user-ID bit, in a file system of its own on dir, which must be an empty
// directory that every user can enter. The file systems of the machine ignore
// that bit. The two copies of cat go next to it, for the user with that id.
//
// It fails with labmodule.ErrNotAThrowawayVM, and touches nothing, on any
// machine but the ones that are booted for a test and discarded afterwards.
func Install(dir string, user int) (*Program, error) {
	if err := labmodule.Throwaway(); err != nil {
		return nil, err
	}
	// The size is a limit, and only what is used takes memory. On some systems
	// cat is one program with all the others of its package, of over 10 MiB.
	if err := unix.Mount("shellwatch-lab", dir, "tmpfs", unix.MS_NODEV, "mode=0755,size=128m"); err != nil {
		return nil, fmt.Errorf("mount a file system for the program of the lab: %w", err)
	}
	p := &Program{
		Path:    filepath.Join(dir, "careless"),
		Planted: filepath.Join(dir, "planted", "cat"),
		Capable: filepath.Join(dir, "capable", "cat"),
		dir:     dir,
	}
	if err := p.build(); err != nil {
		return nil, errors.Join(fmt.Errorf("build the program of the lab: %w", err), p.Remove())
	}
	if err := p.copies(user); err != nil {
		return nil, errors.Join(fmt.Errorf("make the copies of cat of the lab: %w", err), p.Remove())
	}
	return p, nil
}

// copies makes the two copies of cat. The order of the steps matters: a change
// of owner takes the bit and the capabilities away.
func (p *Program) copies(user int) error {
	path, err := exec.LookPath("cat")
	if err != nil {
		return err
	}
	cat, err := os.ReadFile(path) //nolint:gosec // a program of the system
	if err != nil {
		return err
	}
	for _, file := range []string{p.Planted, p.Capable} {
		if err := os.Mkdir(filepath.Dir(file), 0o755); err != nil { //nolint:gosec // the user has to enter it
			return err
		}
		if err := os.WriteFile(file, cat, 0o755); err != nil { //nolint:gosec // the user has to run it
			return err
		}
	}
	if err := os.Chmod(p.Planted, 0o755|os.ModeSetuid); err != nil { //nolint:gosec // the bit is what the copy is for
		return err
	}
	if err := os.Chown(filepath.Dir(p.Planted), user, user); err != nil {
		return err
	}
	if err := os.Chown(p.Capable, user, user); err != nil {
		return err
	}
	// The attribute is a struct vfs_cap_data of revision 2: the flags, of
	// which the lowest makes the capabilities effective, and then the
	// permitted and the inheritable ones in two halves each.
	var attr [20]byte
	binary.LittleEndian.PutUint32(attr[0:], 0x02000001)
	binary.LittleEndian.PutUint32(attr[4:], 1<<unix.CAP_DAC_READ_SEARCH)
	return unix.Setxattr(p.Capable, "security.capability", attr[:], 0)
}

// build compiles the program and gives it its owner and its mode.
func (p *Program) build() error {
	src := filepath.Join(p.dir, "program.c")
	if err := os.WriteFile(src, source, 0o600); err != nil {
		return err
	}
	out, err := exec.Command("gcc", "-O2", "-Wall", "-Wextra", "-Werror", src, "-o", p.Path, "-ldl").CombinedOutput() //nolint:gosec // nothing here comes from outside the test
	if err != nil {
		return fmt.Errorf("gcc: %w\n%s", err, out)
	}
	if err := os.Chown(p.Path, 0, 0); err != nil {
		return err
	}
	return os.Chmod(p.Path, 0o755|os.ModeSetuid) //nolint:gosec // the bit is what the program is for
}

// Remove takes the program and its file system away.
func (p *Program) Remove() error {
	if err := unix.Unmount(p.dir, unix.MNT_DETACH); err != nil {
		return fmt.Errorf("remove the program of the lab: %w", err)
	}
	return nil
}
