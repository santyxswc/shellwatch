//go:build linux && (amd64 || arm64)

/*
 * @file labmodule.go
 * @brief Builds and loads the kernel module of the lab, which gives a process privileges the kernel would not have
 *        given, or changes what the kernel runs as root. It works only inside the throwaway virtual machines of the tests and refuses to run anywhere else.
 * @author Santiago Caicedo
 */

// Package labmodule makes the one thing that the tests of privilege
// escalation cannot make from user space: a change of credentials that the
// kernel does not allow. An exploit gets it through a bug. The lab gets it
// from a small kernel module that does the last step of an exploit when it is
// asked to, on whoever asks.
//
// The module is compiled for the running kernel without its headers. The
// layout of the structures it touches comes from the type information that
// the kernel publishes about itself (BTF), the addresses of its variables from
// its list of symbols, and the string that says which kernel a module is for
// from another module of the same kernel.
package labmodule

import (
	"bytes"
	"debug/elf"
	_ "embed" // for the source of the module
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// name is the name of the module in the kernel.
const name = "shellwatch_lab"

// Trigger is the file that makes the module act on the process that writes to
// it. What it takes is one of the acts.
const Trigger = "/sys/module/" + name + "/parameters/act"

// What the module does to the process that writes the word to Trigger.
const (
	// ActRoot installs the credentials of init.
	ActRoot = "root"
	// ActEffective makes the effective and filesystem user ids root.
	ActEffective = "effective"
	// ActCapabilities gives every capability and changes no id.
	ActCapabilities = "capabilities"

	// The ones below install nothing. A space and the pid of the process
	// follow them.

	// ActOverwrite makes the user ids root in the credentials in use.
	ActOverwrite = "overwrite"
	// ActReplace has the process point to the credentials of root.
	ActReplace = "replace"
	// ActActAs does it only with the pointer to the credentials that the
	// process acts with. The one that says who it is stays as it was.
	ActActAs = "act-as"

	// The ones below change what the kernel starts by itself, and nothing in
	// the process. A space and the new value follow them.

	// ActModprobe has the kernel start another program to load a module.
	ActModprobe = "modprobe"
	// ActCore has it start another one for the memory of a crashed program.
	ActCore = "core"
)

//go:embed src/module.c
var source []byte

// ErrNotBuiltHere is returned on an architecture that the module is not built
// for. How a module is compiled without the headers of its kernel is written
// here for x86-64 alone, and the tests that need the module say that they did
// not run anywhere else.
var ErrNotBuiltHere = errors.New("the module of the lab is built only for x86-64")

// ErrNotAThrowawayVM is returned outside the virtual machines of the tests.
var ErrNotAThrowawayVM = errors.New("this is not a throwaway virtual machine of the tests; what the lab uses to give privileges away is never installed anywhere else")

// Module is the module, loaded.
type Module struct{}

// Load builds the module in dir, loads it and lets every user write to
// Trigger. It fails with ErrNotAThrowawayVM, and touches nothing, on any
// machine but the ones that vimto boots for a test and discards afterwards,
// and with ErrNotBuiltHere, touching nothing either, on an architecture that
// is not x86-64.
func Load(dir string) (*Module, error) {
	if err := Throwaway(); err != nil {
		return nil, err
	}
	if err := Buildable(); err != nil {
		return nil, err
	}
	object, err := build(dir, Variant{})
	if err != nil {
		return nil, fmt.Errorf("build the module of the lab: %w", err)
	}
	f, err := os.Open(object) //nolint:gosec // the file that was just built
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // only read
	if err := unix.FinitModule(int(f.Fd()), "", 0); err != nil {
		return nil, fmt.Errorf("load the module of the lab: %w", err)
	}
	m := &Module{}
	if err := os.Chmod(Trigger, 0o222); err != nil { //nolint:gosec // an ordinary user has to be able to ask
		return nil, errors.Join(fmt.Errorf("open the module of the lab to every user: %w", err), m.Unload())
	}
	return m, nil
}

// Unload removes the module from the kernel.
func (m *Module) Unload() error {
	if err := unix.DeleteModule(name, unix.O_NONBLOCK); err != nil {
		return fmt.Errorf("unload the module of the lab: %w", err)
	}
	return nil
}

// Throwaway returns nil in a virtual machine that vimto booted. Such a
// machine says so in three ways that no other one does together: its root
// file system is shared by the emulator over 9p, its first process is the one
// vimto puts there, and its maker is QEMU.
func Throwaway() error {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotAThrowawayVM, err)
	}
	words := strings.Fields(string(cmdline))
	for _, want := range []string{"rootfstype=9p", "init=/init"} {
		if !slices.Contains(words, want) {
			return fmt.Errorf("%w: the kernel was not started with %s", ErrNotAThrowawayVM, want)
		}
	}
	first, err := os.ReadFile("/proc/1/cmdline")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotAThrowawayVM, err)
	}
	if string(first) != "/init\x00stdio\x00ctrl\x00" {
		return fmt.Errorf("%w: its first process is %q", ErrNotAThrowawayVM, first)
	}
	maker, err := os.ReadFile("/sys/class/dmi/id/sys_vendor")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotAThrowawayVM, err)
	}
	if strings.TrimSpace(string(maker)) != "QEMU" {
		return fmt.Errorf("%w: its maker is %q", ErrNotAThrowawayVM, bytes.TrimSpace(maker))
	}
	return nil
}

// Buildable returns nil on an architecture the module is built for, and
// ErrNotBuiltHere on any other.
func Buildable() error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("%w, and this machine is %s", ErrNotBuiltHere, runtime.GOARCH)
	}
	return nil
}

// Variant is another build of the module, for the tests that look at how a
// module gets into the kernel and not at what it does there.
type Variant struct {
	// Name is the name that the module has in the kernel, and that of its
	// file. Empty means the one of the lab.
	Name string
	// InTree has the module say of itself that it was built with the kernel,
	// as the ones that come with a kernel do.
	InTree bool
}

// Build compiles a variant of the module in dir for the running kernel and
// returns the path of the object. It loads nothing. Like Load it refuses, and
// touches nothing, outside the throwaway machines of the tests.
func Build(dir string, v Variant) (string, error) {
	if err := Throwaway(); err != nil {
		return "", err
	}
	if err := Buildable(); err != nil {
		return "", err
	}
	object, err := build(dir, v)
	if err != nil {
		return "", fmt.Errorf("build the module of the lab: %w", err)
	}
	return object, nil
}

// build compiles the module for the running kernel and returns the path of
// the object.
func build(dir string, v Variant) (string, error) {
	name := name
	if v.Name != "" {
		name = v.Name
	}
	magic, err := vermagic()
	if err != nil {
		return "", err
	}
	layout, err := layoutOfTheKernel()
	if err != nil {
		return "", err
	}
	src, object := filepath.Join(dir, name+".c"), filepath.Join(dir, name+".ko")
	if err := os.WriteFile(src, source, 0o600); err != nil {
		return "", err
	}
	args := []string{
		"-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-c", src, "-o", object,
		// How the kernel itself is compiled: no code that moves, no red
		// zone below the stack, no vector registers.
		"-fno-pic", "-fno-pie", "-mcmodel=kernel", "-mno-red-zone", "-mno-sse", "-mno-mmx",
		// None of the help a user program gets from its library.
		"-fno-stack-protector", "-fno-asynchronous-unwind-tables",
		// The kernel may demand a mark at the target of an indirect call.
		"-fcf-protection=branch",
		fmt.Sprintf("-DMODULE_NAME=%q", name),
		fmt.Sprintf("-DVERMAGIC=%q", magic),
	}
	if v.InTree {
		args = append(args, "-DINTREE")
	}
	out, err := exec.Command("gcc", append(args, layout...)...).CombinedOutput() //nolint:gosec // nothing here comes from outside the test
	if err != nil {
		return "", fmt.Errorf("gcc: %w\n%s", err, out)
	}
	return object, nil
}

// layoutOfTheKernel returns, as arguments for the compiler, where the running
// kernel keeps what the module touches.
func layoutOfTheKernel() ([]string, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("read the types of the kernel: %w", err)
	}
	var module, cred, task *btf.Struct
	if err := spec.TypeByName("module", &module); err != nil {
		return nil, fmt.Errorf("find struct module: %w", err)
	}
	if err := spec.TypeByName("cred", &cred); err != nil {
		return nil, fmt.Errorf("find struct cred: %w", err)
	}
	if err := spec.TypeByName("task_struct", &task); err != nil {
		return nil, fmt.Errorf("find struct task_struct: %w", err)
	}
	args := []string{fmt.Sprintf("-DMODULE_SIZE=%d", module.Size)}
	for _, f := range []struct {
		macro, field string
		in           *btf.Struct
	}{
		{"MODULE_NAME_OFF", "name", module},
		{"MODULE_INIT_OFF", "init", module},
		{"MODULE_EXIT_OFF", "exit", module},
		{"TASK_CRED", "cred", task},
		{"TASK_REAL_CRED", "real_cred", task},
		{"CRED_USAGE", "usage", cred},
		{"CRED_UID", "uid", cred},
		{"CRED_EUID", "euid", cred},
		{"CRED_SUID", "suid", cred},
		{"CRED_FSUID", "fsuid", cred},
		{"CRED_CAP_PERMITTED", "cap_permitted", cred},
		{"CRED_CAP_EFFECTIVE", "cap_effective", cred},
	} {
		off, err := offset(f.in, f.field)
		if err != nil {
			return nil, err
		}
		args = append(args, fmt.Sprintf("-D%s=%d", f.macro, off))
	}
	symbols, err := os.ReadFile("/proc/kallsyms")
	if err != nil {
		return nil, fmt.Errorf("read the symbols of the kernel: %w", err)
	}
	for macro, symbol := range map[string]string{"MODPROBE_PATH": "modprobe_path", "CORE_PATTERN": "core_pattern"} {
		args = append(args, fmt.Sprintf("-D%s=%#xUL", macro, addressOf(symbols, symbol)))
	}
	last, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return nil, err
	}
	var highest uint
	if _, err := fmt.Sscan(string(last), &highest); err != nil || highest > 63 {
		return nil, fmt.Errorf("the highest capability of the kernel is %q", last)
	}
	return append(args, fmt.Sprintf("-DCAPABILITIES=%#xULL", ^uint64(0)>>(63-highest))), nil
}

// offset returns where a field is in a structure, in bytes.
func offset(s *btf.Struct, field string) (uint32, error) {
	for _, m := range s.Members {
		if m.Name == field {
			return m.Offset.Bytes(), nil
		}
	}
	return 0, fmt.Errorf("struct %s of this kernel has no field %s", s.Name, field)
}

// addressOf returns where a variable of the kernel is, from the list of its
// symbols, or 0 if the list does not say.
func addressOf(symbols []byte, name string) uint64 {
	for line := range strings.Lines(string(symbols)) {
		// The address, the type and the name. Those of modules have a fourth.
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != name {
			continue
		}
		address, err := strconv.ParseUint(f[0], 16, 64)
		if err != nil {
			return 0
		}
		return address
	}
	return 0
}

// vermagic returns the string that a module of the running kernel must carry,
// from the first one that is found.
func vermagic() (string, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", err
	}
	root := filepath.Join("/usr/lib/modules", unix.ByteSliceToString(uts.Release[:]))
	magic := ""
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".ko" {
			return err
		}
		if magic, err = magicOf(path); err != nil {
			return err
		}
		return fs.SkipAll
	})
	if err != nil {
		return "", fmt.Errorf("look for a module of the kernel: %w", err)
	}
	if magic == "" {
		return "", fmt.Errorf("no module of the kernel under %s to take its version string from", root)
	}
	return magic, nil
}

// magicOf returns the version string of a module.
func magicOf(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // only read
	section := f.Section(".modinfo")
	if section == nil {
		return "", fmt.Errorf("%s has no .modinfo section", path)
	}
	info, err := section.Data()
	if err != nil {
		return "", err
	}
	for _, field := range bytes.Split(info, []byte{0}) {
		if magic, ok := bytes.CutPrefix(field, []byte("vermagic=")); ok {
			return string(magic), nil
		}
	}
	return "", fmt.Errorf("%s does not say which kernel it is for", path)
}
