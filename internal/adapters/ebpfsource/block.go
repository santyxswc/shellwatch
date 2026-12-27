//go:build linux && (amd64 || arm64)

/*
 * @file block.go
 * @brief Loads the programs that refuse an execution only when that was asked for, tells them which names are
 *        those of a shell and which programs an exception names, and says why a kernel cannot refuse.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// blockPrograms are the programs that refuse an execution. A kernel that was
// built without the BPF security module cannot load them, so they are left
// out of what is loaded unless they are asked for.
var blockPrograms = []string{
	shellwatchProgSwBlock, shellwatchProgSwBlockSpare, shellwatchProgSwBlockBornAt, shellwatchProgSwBlockBornSpare,
}

// lsmModule is the name of the BPF security module in the list of the kernel.
const lsmModule = "bpf"

// lsmList is where the kernel lists the security modules that are active,
// below where sysfs is mounted.
const lsmList = "kernel/security/lsm"

// maxLSMList bounds what is read of that list. It is one short line.
const maxLSMList = 4096

// blockMaps are the maps that only those programs use.
var blockMaps = []string{"sw_shell_names", "sw_block_excepted", "sw_block_born"}

// load puts the maps and the programs of spec into the kernel. With block
// unset, the programs that refuse an execution and their maps are not loaded,
// and their fields stay nil.
//
// What is loaded, and in which order, is said by the fields of a struct, as in
// the generated loader. The order matters to what a kernel that refuses
// answers: it is the first thing asked for that says why.
func load(spec *ebpf.CollectionSpec, block bool) (shellwatchObjects, error) {
	var objs shellwatchObjects
	if block {
		if err := spec.LoadAndAssign(&objs, nil); err != nil {
			return shellwatchObjects{}, err
		}
		return objs, nil
	}

	// The same fields in the same order, without those of blocking.
	var fields []reflect.StructField
	var into []reflect.Value
	for _, part := range []reflect.Value{
		reflect.ValueOf(&objs.shellwatchPrograms).Elem(),
		reflect.ValueOf(&objs.shellwatchMaps).Elem(),
		reflect.ValueOf(&objs.shellwatchVariables).Elem(),
	} {
		for j := range part.NumField() {
			field := part.Type().Field(j)
			name := field.Tag.Get("ebpf")
			if slices.Contains(blockPrograms, name) || slices.Contains(blockMaps, name) {
				continue
			}
			fields = append(fields, reflect.StructField{Name: fmt.Sprintf("F%d", len(fields)), Type: field.Type, Tag: field.Tag})
			into = append(into, part.Field(j))
		}
	}
	rest := reflect.New(reflect.StructOf(fields))
	if err := spec.LoadAndAssign(rest.Interface(), nil); err != nil {
		return shellwatchObjects{}, err
	}
	for i := range into {
		into[i].Set(rest.Elem().Field(i))
	}
	return objs, nil
}

// canBlock reports why this kernel cannot refuse an execution, or nil when it
// can. sysRoot is where sysfs is mounted.
//
// The kernel loads and attaches a program of the BPF security module even when
// the module is not active, and then never runs it. The list of active modules
// is the only place that tells, so it has to be readable and has to name bpf.
func canBlock(sysRoot string) error {
	path := filepath.Join(sysRoot, lsmList)
	f, err := os.Open(path) //nolint:gosec // a fixed path under /sys
	if err != nil {
		return fmt.Errorf("%w: the list of active security modules cannot be read, so it is not known whether the BPF one is among them: %w", ErrCannotBlock, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	data := make([]byte, maxLSMList)
	n, err := f.Read(data)
	if err != nil && n == 0 {
		return fmt.Errorf("%w: the list of active security modules cannot be read: %w", ErrCannotBlock, &os.PathError{Op: "read", Path: path, Err: err})
	}
	active := strings.Split(strings.TrimSpace(string(data[:n])), ",")
	if !slices.Contains(active, lsmModule) {
		return fmt.Errorf("%w: the BPF security module is not active on this kernel (%s says %q); it needs CONFIG_BPF_LSM and bpf in the lsm= parameter of the kernel",
			ErrCannotBlock, path, strings.TrimSpace(string(data[:n])))
	}
	return nil
}

// shellName returns the key of a name in the map of the kernel side: the name
// followed by zeros.
func shellName(name string) (shellwatchSwShellName, error) {
	var key shellwatchSwShellName
	if name == "" || len(name) > len(key.Name) {
		return key, fmt.Errorf("the name %q of a shell does not fit in the %d bytes that the kernel side compares", name, len(key.Name))
	}
	for i := range len(name) {
		key.Name[i] = int8(name[i]) //nolint:gosec // a byte, kept as the kernel has it
	}
	return key, nil
}

// setBlock writes what the programs that refuse an execution decide with: the
// names of the shells and the programs that an exception names. It is done
// before they are attached, so they never run without it.
func (s *Source) setBlock(b *Block) error {
	yes := uint8(1)
	for _, name := range b.Shells {
		key, err := shellName(name)
		if err != nil {
			return err
		}
		if err := s.objs.SwShellNames.Put(key, yes); err != nil {
			return fmt.Errorf("tell the kernel side the names of the shells: %w", err)
		}
	}
	for _, file := range b.Excepted {
		if err := s.objs.SwBlockExcepted.Put(shellwatchSwFileId{Ino: file.Ino, Dev: file.Dev}, yes); err != nil {
			if errors.Is(err, unix.E2BIG) {
				return fmt.Errorf("there are more programs named by exceptions than the %d the kernel side has room for", s.objs.SwBlockExcepted.MaxEntries())
			}
			return fmt.Errorf("tell the kernel side the programs that exceptions name: %w", err)
		}
	}
	return nil
}

// attachBlock attaches the programs that refuse an execution.
func (s *Source) attachBlock() error {
	// First what notes down the tasks, then what reads the notes.
	for _, prog := range []*ebpf.Program{s.objs.SwBlockBornAt, s.objs.SwBlockBornSpare} {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCannotBlock, wrapLoadError("attach to the creation of a task", err))
		}
		s.links = append(s.links, l)
	}
	for _, prog := range []*ebpf.Program{s.objs.SwBlock, s.objs.SwBlockSpare} {
		l, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCannotBlock, wrapLoadError("attach to bprm_check_security", err))
		}
		s.links = append(s.links, l)
	}
	return nil
}

// CheckBlock reports why this kernel cannot refuse an execution, or nil when
// it can: the BPF security module is active and the verifier accepts the
// programs. Nothing is attached.
func CheckBlock() error {
	if err := canBlock("/sys"); err != nil {
		return err
	}
	return check(true)
}
