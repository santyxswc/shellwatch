//go:build linux && (amd64 || arm64)

/*
 * @file overlay.go
 * @brief Tells the kernel programs where overlayfs keeps the files behind its inodes, from its type information.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// overlayLayout is where overlayfs keeps the files behind an inode, in bytes.
// upper, lower and entry count from the inode itself. The zero value means
// that nothing is known, and then no layer is reported.
type overlayLayout struct {
	upper, lower, entry uint32
	// count and first are places in what entry points to.
	count, first uint32
}

// setOverlay writes the layout of the overlayfs of this kernel into the
// constants of the programs. A kernel without overlayfs, or one that has not
// loaded its module yet, is not an error.
func setOverlay(spec *ebpf.CollectionSpec) error {
	layout, err := kernelOverlay()
	if err != nil {
		return err
	}
	for name, value := range map[string]uint32{
		"sw_ovl_upper": layout.upper, "sw_ovl_lower": layout.lower, "sw_ovl_entry": layout.entry,
		"sw_ovl_count": layout.count, "sw_ovl_first": layout.first,
	} {
		v := spec.Variables[name]
		if v == nil {
			return fmt.Errorf("the embedded BPF object has no constant %s", name)
		}
		if err := v.Set(value); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}

// kernelOverlay reads the layout from the type information of the running
// kernel, or from that of the module.
func kernelOverlay() (overlayLayout, error) {
	types, err := btf.LoadKernelSpec()
	if err != nil {
		return overlayLayout{}, wrapLoadError("read the type information of the kernel", err)
	}
	layout, err := layoutOf(types)
	if !errors.Is(err, btf.ErrNotFound) {
		return layout, err
	}
	module, err := btf.LoadKernelModuleSpec("overlay")
	if err != nil {
		// Not loaded, not built, or without type information.
		return overlayLayout{}, nil //nolint:nilerr // programs on an overlay are then known by one identity and not two
	}
	layout, err = layoutOf(module)
	if errors.Is(err, btf.ErrNotFound) {
		return overlayLayout{}, nil
	}
	return layout, err
}

// layoutOf finds the layout in some type information. A structure that is not
// one of the two that are known gives the zero value: reading at a place that
// was guessed would report a file that is not the one.
func layoutOf(types *btf.Spec) (overlayLayout, error) {
	var inode, entry, path *btf.Struct
	if err := types.TypeByName("ovl_inode", &inode); err != nil {
		return overlayLayout{}, err
	}
	if err := types.TypeByName("ovl_path", &path); err != nil {
		return overlayLayout{}, err
	}
	self, okSelf := offsetOf(inode, "vfs_inode")
	upper, okUpper := offsetOf(inode, "__upperdentry")
	dentry, okDentry := offsetOf(path, "dentry")
	if !okSelf || !okUpper || !okDentry || upper <= self {
		return overlayLayout{}, nil
	}
	layout := overlayLayout{upper: upper - self}

	if lower, ok := offsetOf(inode, "lowerpath"); ok && lower > self {
		layout.lower = lower - self + dentry
		return layout, nil
	}
	list, ok := offsetOf(inode, "oe")
	if !ok || list <= self {
		return overlayLayout{}, nil
	}
	if err := types.TypeByName("ovl_entry", &entry); err != nil {
		return overlayLayout{}, err
	}
	count, okCount := offsetOf(entry, "__numlower")
	first, okFirst := offsetOf(entry, "__lowerstack")
	if !okCount || !okFirst {
		return overlayLayout{}, nil
	}
	layout.entry, layout.count, layout.first = list-self, count, first+dentry
	return layout, nil
}

// offsetOf returns where a member of a structure is, in bytes.
func offsetOf(s *btf.Struct, name string) (uint32, bool) {
	for i := range s.Members {
		if s.Members[i].Name == name {
			return s.Members[i].Offset.Bytes(), true
		}
	}
	return 0, false
}
