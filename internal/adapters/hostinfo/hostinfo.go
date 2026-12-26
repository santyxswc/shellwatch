/*
 * @file hostinfo.go
 * @brief Collects the facts about the running machine that the diagnosis needs.
 * @author Santiago Caicedo
 */

// Package hostinfo reads from the machine the facts that decide whether the
// sensor can run on it. It changes nothing.
package hostinfo

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"

	"github.com/santyxswc/shellwatch/internal/app"
)

// Paths of the files that are read, relative to the root of the file system.
const (
	btfPath          = "sys/kernel/btf/vmlinux"
	statusPath       = "proc/self/status"
	lockdownPath     = "sys/kernel/security/lockdown"
	lsmPath          = "sys/kernel/security/lsm"
	unprivilegedPath = "proc/sys/kernel/unprivileged_bpf_disabled"
	mountinfoPath    = "proc/self/mountinfo"
)

// maxFileSize bounds what is read from any of the files.
const maxFileSize = 1 << 20

var lsmName = regexp.MustCompile(`^[a-z0-9_-]+$`)

// TypeFinder looks up a type by name in the kernel's BTF. *btf.Spec is one.
type TypeFinder interface {
	TypeByName(name string, typ any) error
}

// Collector holds where the facts come from. All fields but LoadPrograms and
// CheckBlock must be set.
type Collector struct {
	// FS is the root file system of the machine.
	FS fs.FS
	// Uname returns the hardware name and the kernel release.
	Uname func() (machine, release string, err error)
	// LoadBTF returns the types of the running kernel.
	LoadBTF func() (TypeFinder, error)
	// HaveMapType and HaveProgramType ask the kernel for a feature.
	HaveMapType     func(ebpf.MapType) error
	HaveProgramType func(ebpf.ProgramType) error
	// LoadPrograms loads the sensor's own programs and releases them. When it
	// is nil the load is not tried.
	LoadPrograms func() error
	// CheckBlock says why this kernel cannot refuse an execution, or nil when
	// it can. When it is nil it is not asked.
	CheckBlock func() error
}

// Live returns the collector of the running machine.
func Live() Collector {
	return Collector{
		FS:    os.DirFS("/"),
		Uname: uname,
		LoadBTF: func() (TypeFinder, error) {
			spec, err := btf.LoadKernelSpec()
			if err != nil {
				return nil, err
			}
			return spec, nil
		},
		HaveMapType:     features.HaveMapType,
		HaveProgramType: features.HaveProgramType,
	}
}

// Collect gathers the facts. A fact that cannot be read is left unknown; it is
// an error only when the machine cannot be identified at all.
func (c Collector) Collect() (app.HostFacts, error) {
	machine, release, err := c.Uname()
	if err != nil {
		return app.HostFacts{}, fmt.Errorf("identify the machine: %w", err)
	}
	facts := app.HostFacts{
		Machine:       machine,
		KernelRelease: release,
		BTF:           c.btfPresence(),
		Lockdown:      c.lockdown(),
		LSMs:          c.lsms(),
		CgroupV2:      c.cgroupV2(),
		Hooks:         c.hooks(),
		RingBuf:       probeResult(c.HaveMapType(ebpf.RingBuf)),
		Tracing:       probeResult(c.HaveProgramType(ebpf.Tracing)),
	}
	facts.CapEff, facts.CapEffKnown = c.capEff()
	facts.UnprivilegedBPFDisabled = c.unprivilegedBPF()
	if c.LoadPrograms != nil {
		facts.Programs, facts.ProgramsError = loadResult(c.LoadPrograms())
	}
	if c.CheckBlock != nil {
		facts.Block, facts.BlockError = loadResult(c.CheckBlock())
	}
	return facts, nil
}

// maxKernelAnswer bounds how much of a load error is kept: the first line says
// what failed, and a verifier log can run to megabytes.
const maxKernelAnswer = 300

// loadResult classifies the error of loading the sensor's programs and keeps
// the first line of what the kernel answered.
func loadResult(err error) (app.ProbeResult, string) {
	result := probeResult(err)
	if result == app.ProbeSupported || result == app.ProbeNeedsPrivileges {
		return result, ""
	}
	said, _, _ := strings.Cut(err.Error(), "\n")
	if len(said) > maxKernelAnswer {
		said = said[:maxKernelAnswer]
	}
	return result, said
}

// read returns the contents of a file, up to maxFileSize.
func (c Collector) read(path string) (string, error) {
	f, err := c.FS.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // read-only file
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// btfPresence says whether the kernel publishes its type information.
func (c Collector) btfPresence() app.Presence {
	switch _, err := fs.Stat(c.FS, btfPath); {
	case err == nil:
		return app.Present
	case errors.Is(err, fs.ErrNotExist):
		return app.Absent
	default:
		return app.PresenceUnknown
	}
}

// capEff reads the effective capability set of this process.
func (c Collector) capEff() (uint64, bool) {
	status, err := c.read(statusPath)
	if err != nil {
		return 0, false
	}
	for line := range strings.Lines(status) {
		value, found := strings.CutPrefix(line, "CapEff:")
		if !found {
			continue
		}
		set, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		return set, err == nil
	}
	return 0, false
}

// lockdown returns the mode shown in square brackets.
func (c Collector) lockdown() app.LockdownMode {
	text, err := c.read(lockdownPath)
	if errors.Is(err, fs.ErrNotExist) {
		return app.LockdownAbsent
	}
	if err != nil {
		return app.LockdownUnknown
	}
	_, rest, _ := strings.Cut(text, "[")
	mode, _, closed := strings.Cut(rest, "]")
	if !closed {
		return app.LockdownUnknown
	}
	switch mode {
	case "none":
		return app.LockdownNone
	case "integrity":
		return app.LockdownIntegrity
	case "confidentiality":
		return app.LockdownConfidentiality
	default:
		return app.LockdownUnknown
	}
}

// lsms returns the active security modules, or nil when the list cannot be read
// or holds something that is not a module name.
func (c Collector) lsms() []string {
	text, err := c.read(lsmPath)
	if err != nil {
		return nil
	}
	names := strings.Split(strings.TrimSpace(text), ",")
	for _, name := range names {
		if !lsmName.MatchString(name) {
			return nil
		}
	}
	return names
}

// cgroupV2 says whether the unified control group hierarchy is among the
// mounts of this process. Spaces inside a mount point are escaped in
// mountinfo, so the separator and the type cannot be forged by a path.
func (c Collector) cgroupV2() app.Presence {
	text, err := c.read(mountinfoPath)
	if err != nil {
		return app.PresenceUnknown
	}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.Contains(line, " - cgroup2 ") {
			return app.Present
		}
	}
	if len(text) >= maxFileSize {
		// The list was cut short: the mount may be in the part not read.
		return app.PresenceUnknown
	}
	return app.Absent
}

// unprivilegedBPF reads the sysctl, or returns nil when it cannot.
func (c Collector) unprivilegedBPF() *int {
	text, err := c.read(unprivilegedPath)
	if err != nil {
		return nil
	}
	value, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil {
		return nil
	}
	return &value
}

// hooks looks every hook up in the kernel's BTF. It returns nil when the types
// cannot be loaded.
func (c Collector) hooks() map[string]app.Presence {
	types, err := c.LoadBTF()
	if err != nil {
		return nil
	}
	found := make(map[string]app.Presence)
	for _, h := range app.Hooks() {
		found[h.Name] = lookup(types, h)
	}
	return found
}

// lookup says whether the kernel's BTF has the type that stands for a hook.
func lookup(types TypeFinder, h app.Hook) app.Presence {
	var err error
	if h.Kind == app.HookTypedef {
		var typedef *btf.Typedef
		err = types.TypeByName(h.Name, &typedef)
	} else {
		var function *btf.Func
		err = types.TypeByName(h.Name, &function)
	}
	switch {
	// Several functions of one name still mean the name is there.
	case err == nil, errors.Is(err, btf.ErrMultipleMatches):
		return app.Present
	case errors.Is(err, btf.ErrNotFound):
		return app.Absent
	default:
		return app.PresenceUnknown
	}
}

// probeResult classifies the error of a feature probe.
func probeResult(err error) app.ProbeResult {
	switch {
	case err == nil:
		return app.ProbeSupported
	case errors.Is(err, ebpf.ErrNotSupported):
		return app.ProbeUnsupported
	case errors.Is(err, fs.ErrPermission):
		return app.ProbeNeedsPrivileges
	default:
		return app.ProbeFailed
	}
}
