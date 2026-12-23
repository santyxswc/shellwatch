//go:build linux && amd64

/*
 * @file labsetuid.go
 * @brief Builds and installs the set-user-ID program of the lab, which runs the code that its user chooses. It works
 *        only inside the throwaway virtual machines of the tests and refuses to run anywhere else.
 * @author Santiago Caicedo
 */

// Package labsetuid installs a set-user-ID program with a bug: whoever runs it
// chooses a library that it loads, or a program that it executes, as root.
//
// Many programs of real systems had such a bug, each one its own, and a system
// with one of them cannot be asked of whoever runs the tests. How the choice
// is made changes from one to another. What happens then does not.
package labsetuid

import (
	_ "embed" // for the source of the program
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

// Program is the program, installed.
type Program struct {
	// Path is where it is. Every user can run it.
	Path string
	dir  string
}

// Install builds the program and puts it, owned by root and with the
// set-user-ID bit, in a file system of its own on dir, which must be an empty
// directory that every user can enter. The file systems of the machine ignore
// that bit.
//
// It fails with labmodule.ErrNotAThrowawayVM, and touches nothing, on any
// machine but the ones that are booted for a test and discarded afterwards.
func Install(dir string) (*Program, error) {
	if err := labmodule.Throwaway(); err != nil {
		return nil, err
	}
	if err := unix.Mount("shellwatch-lab", dir, "tmpfs", unix.MS_NODEV, "mode=0755,size=16m"); err != nil {
		return nil, fmt.Errorf("mount a file system for the program of the lab: %w", err)
	}
	p := &Program{Path: filepath.Join(dir, "careless"), dir: dir}
	if err := p.build(); err != nil {
		return nil, errors.Join(fmt.Errorf("build the program of the lab: %w", err), p.Remove())
	}
	return p, nil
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
