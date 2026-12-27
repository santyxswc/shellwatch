/*
 * @file doctor.go
 * @brief Use case that decides, from the raw facts about a machine, whether the sensor can run on it and why not.
 * @author Santiago Caicedo
 */

package app

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Presence says whether something was found on the machine. The zero value
// means it could not be determined.
type Presence int

// The values of Presence.
const (
	PresenceUnknown Presence = iota
	Present
	Absent
)

// LockdownMode is the active mode of the kernel lockdown. The zero value means
// it could not be determined.
type LockdownMode int

// The lockdown modes. LockdownAbsent means the kernel does not expose it.
const (
	LockdownUnknown LockdownMode = iota
	LockdownAbsent
	LockdownNone
	LockdownIntegrity
	LockdownConfidentiality
)

// ProbeResult is the outcome of asking the kernel for a feature. The zero value
// means the probe did not give an answer.
type ProbeResult int

// The outcomes of a probe.
const (
	ProbeFailed ProbeResult = iota
	ProbeSupported
	ProbeUnsupported
	ProbeNeedsPrivileges
)

// HookKind is the kind of BTF type that shows that a hook exists.
type HookKind int

// The kinds of hook.
const (
	HookTypedef HookKind = iota
	HookFunc
)

// Hook is a point of the kernel the sensor attaches to, as it is named in BTF.
type Hook struct {
	Name string
	Kind HookKind
	// Required is true when the sensor does not work without the hook, and
	// false when only a planned detection needs it.
	Required bool
}

// Hooks returns the hooks a machine is checked for, in report order.
func Hooks() []Hook {
	return []Hook{
		{Name: "btf_trace_sched_process_exec", Kind: HookTypedef, Required: true},
		{Name: "btf_trace_sched_process_fork", Kind: HookTypedef, Required: true},
		{Name: "btf_trace_sched_process_exit", Kind: HookTypedef, Required: true},
		{Name: "bpf_iter_task", Kind: HookFunc, Required: true},
		{Name: "btf_trace_cgroup_mkdir", Kind: HookTypedef, Required: true},
		{Name: "btf_trace_cgroup_rmdir", Kind: HookTypedef, Required: true},
		{Name: "commit_creds", Kind: HookFunc},
		{Name: "security_mmap_file", Kind: HookFunc},
	}
}

// HostFacts are the raw facts about a machine. Every field has a zero value
// that means "not known". Strings come from the machine and are not trusted.
type HostFacts struct {
	// Machine is the hardware name, as printed by uname -m.
	Machine string
	// KernelRelease is the release, as printed by uname -r.
	KernelRelease string
	// BTF says whether the kernel publishes its own type information.
	BTF Presence
	// CapEff is the effective capability set of the process. It is meaningful
	// only when CapEffKnown is true.
	CapEff      uint64
	CapEffKnown bool
	Lockdown    LockdownMode
	// UnprivilegedBPFDisabled is the value of the sysctl of the same name, or
	// nil when it could not be read.
	UnprivilegedBPFDisabled *int
	// LSMs are the active security modules, or nil when they could not be read.
	LSMs []string
	// CgroupV2 says whether the unified control group hierarchy is mounted
	// where this process sees it.
	CgroupV2 Presence
	// Hooks says which hooks are in the kernel's BTF, by hook name.
	Hooks   map[string]Presence
	RingBuf ProbeResult
	Tracing ProbeResult
	// Programs is the outcome of loading the sensor's own programs, without
	// attaching them. ProgramsError is what the kernel answered when it
	// refused them.
	Programs      ProbeResult
	ProgramsError string
	// Block is the outcome of asking whether this kernel can refuse an
	// execution, and BlockError why it cannot.
	Block      ProbeResult
	BlockError string
}

// Status is the verdict of one check.
type Status string

// The verdicts of a check.
const (
	StatusOK      Status = "ok"
	StatusWarn    Status = "warn"
	StatusFail    Status = "fail"
	StatusUnknown Status = "unknown"
)

// Check is one thing that was looked at.
type Check struct {
	// ID identifies the check and does not change between versions.
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status Status `json:"status"`
	// Detail is one sentence giving the reason. Text taken from the machine
	// is quoted and escaped.
	Detail string `json:"detail"`
}

// Report is the result of a diagnosis.
type Report struct {
	Checks []Check `json:"checks"`
	// CanRun is true when no check failed.
	CanRun bool `json:"can_run"`
}

// Capability numbers, from linux/capability.h.
const (
	capSysAdmin = 21
	capPerfmon  = 38
	capBPF      = 39
)

// The hardware names of the architectures the programs are built for, as
// uname -m prints them.
const (
	machineX86   = "x86_64"
	machineArm64 = "aarch64"
)

// The oldest kernel that is supported. On arm64 it is a newer one: a program
// can be attached to a function of the kernel there only since 6.4.
const (
	minKernelMajor = 5
	minKernelMinor = 15

	minArm64KernelMajor = 6
	minArm64KernelMinor = 4
)

var releasePattern = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:[.+_-].*)?$`)

// Diagnose turns the facts about a machine into a report.
func Diagnose(f HostFacts) Report {
	checks := []Check{
		checkArch(f.Machine),
		checkKernel(f.Machine, f.KernelRelease),
		checkBTF(f.BTF),
		checkCapabilities(f),
		checkLockdown(f.Lockdown),
		checkUnprivilegedBPF(f.UnprivilegedBPFDisabled),
		checkLSMs(f.LSMs),
		checkCgroupV2(f.CgroupV2),
	}
	for _, h := range Hooks() {
		checks = append(checks, checkHook(h, f.Hooks[h.Name]))
	}
	checks = append(checks,
		checkProbe("feature.ringbuf", "Ring buffer map", f.RingBuf),
		checkProbe("feature.tracing", "Tracing programs", f.Tracing),
		checkPrograms(f.Programs, f.ProgramsError),
		checkBlocking(f),
	)
	return Report{
		Checks: checks,
		CanRun: !slices.ContainsFunc(checks, func(c Check) bool { return c.Status == StatusFail }),
	}
}

// checkArch accepts only the architectures the programs are built for.
func checkArch(machine string) Check {
	c := Check{ID: "arch", Title: "Architecture"}
	switch machine {
	case "":
		c.Status, c.Detail = StatusUnknown, "the hardware name could not be read"
	case machineX86:
		c.Status, c.Detail = StatusOK, "x86-64"
	case machineArm64:
		c.Status, c.Detail = StatusOK, "arm64"
	default:
		c.Status, c.Detail = StatusFail, fmt.Sprintf("only x86-64 and arm64 are supported, this machine is %s", strconv.QuoteToASCII(machine))
	}
	return c
}

// checkKernel compares the release with the oldest kernel that is supported
// on the architecture of the machine.
func checkKernel(machine, release string) Check {
	c := Check{ID: "kernel", Title: "Kernel release"}
	minMajor, minMinor, onArch := minKernelMajor, minKernelMinor, ""
	if machine == machineArm64 {
		minMajor, minMinor, onArch = minArm64KernelMajor, minArm64KernelMinor, " on arm64"
	}
	major, minor, ok := parseRelease(release)
	switch {
	case !ok:
		c.Status = StatusUnknown
		c.Detail = fmt.Sprintf("could not parse the release %s", strconv.QuoteToASCII(release))
	case major < minMajor || (major == minMajor && minor < minMinor):
		c.Status = StatusFail
		c.Detail = fmt.Sprintf("%s is older than %d.%d", strconv.QuoteToASCII(release), minMajor, minMinor)
		if onArch != "" {
			c.Detail += ", the first kernel that attaches a program to a kernel function" + onArch
		}
	default:
		c.Status = StatusOK
		c.Detail = fmt.Sprintf("%s is %d.%d or newer", strconv.QuoteToASCII(release), minMajor, minMinor)
	}
	return c
}

// parseRelease returns the major and minor numbers of a kernel release.
func parseRelease(release string) (major, minor int, ok bool) {
	m := releasePattern.FindStringSubmatch(release)
	if m == nil {
		return 0, 0, false
	}
	major, errMajor := strconv.Atoi(m[1])
	minor, errMinor := strconv.Atoi(m[2])
	if errMajor != nil || errMinor != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// checkBTF requires the kernel's own type information, which CO-RE relocates
// the programs against.
func checkBTF(p Presence) Check {
	c := Check{ID: "btf", Title: "Kernel BTF"}
	switch p {
	case Present:
		c.Status, c.Detail = StatusOK, "/sys/kernel/btf/vmlinux exists"
	case Absent:
		c.Status, c.Detail = StatusFail, "/sys/kernel/btf/vmlinux is missing; the kernel was built without CONFIG_DEBUG_INFO_BTF"
	default:
		c.Status, c.Detail = StatusUnknown, "could not look for /sys/kernel/btf/vmlinux"
	}
	return c
}

// checkCapabilities requires what loading tracing programs takes.
func checkCapabilities(f HostFacts) Check {
	c := Check{ID: "privileges", Title: "Capabilities"}
	if !f.CapEffKnown {
		c.Status, c.Detail = StatusUnknown, "could not read the effective capabilities of this process"
		return c
	}
	has := func(n int) bool { return f.CapEff&(1<<n) != 0 }
	if has(capSysAdmin) {
		c.Status, c.Detail = StatusOK, "CAP_SYS_ADMIN is effective"
		return c
	}
	var missing []string
	if !has(capBPF) {
		missing = append(missing, "CAP_BPF")
	}
	if !has(capPerfmon) {
		missing = append(missing, "CAP_PERFMON")
	}
	if len(missing) == 0 {
		c.Status, c.Detail = StatusOK, "CAP_BPF and CAP_PERFMON are effective"
		return c
	}
	c.Status = StatusFail
	c.Detail = fmt.Sprintf("missing %s; run as root or grant the capabilities", strings.Join(missing, " and "))
	return c
}

// checkLockdown fails only on the mode that forbids BPF from reading kernel
// memory.
func checkLockdown(mode LockdownMode) Check {
	c := Check{ID: "lockdown", Title: "Kernel lockdown", Status: StatusOK}
	switch mode {
	case LockdownAbsent:
		c.Detail = "lockdown is not built in"
	case LockdownNone:
		c.Detail = "mode is none"
	case LockdownIntegrity:
		c.Detail = "mode is integrity, which allows the sensor"
	case LockdownConfidentiality:
		c.Status, c.Detail = StatusFail, "mode is confidentiality, which forbids reading kernel memory from BPF"
	default:
		c.Status, c.Detail = StatusUnknown, "could not determine the lockdown mode"
	}
	return c
}

// checkUnprivilegedBPF shows the sysctl; it never decides the verdict.
func checkUnprivilegedBPF(value *int) Check {
	c := Check{ID: "unprivileged-bpf", Title: "Unprivileged BPF"}
	if value == nil {
		c.Status, c.Detail = StatusUnknown, "could not read kernel.unprivileged_bpf_disabled"
		return c
	}
	c.Status = StatusOK
	c.Detail = fmt.Sprintf("kernel.unprivileged_bpf_disabled is %d (informational)", *value)
	return c
}

// checkLSMs lists the security modules that are active. What the list means
// for refusing an execution is said by checkBlocking.
func checkLSMs(lsms []string) Check {
	c := Check{ID: "lsm", Title: "Security modules"}
	if lsms == nil {
		c.Status, c.Detail = StatusUnknown, "could not read /sys/kernel/security/lsm"
		return c
	}
	quoted := make([]string, len(lsms))
	for i, name := range lsms {
		quoted[i] = strconv.QuoteToASCII(name)
	}
	c.Status, c.Detail = StatusOK, "active: "+strings.Join(quoted, ", ")
	return c
}

// lsmOfBlocking is the security module that refusing an execution needs.
const lsmOfBlocking = "bpf"

// checkBlocking says whether `run -block` can refuse an execution on this
// kernel. It never fails the diagnosis: the sensor detects without it, and
// asked to refuse where it cannot, it ends with the same reason.
func checkBlocking(f HostFacts) Check {
	c := Check{ID: "blocking", Title: "Blocking"}
	const without = "; the sensor detects without it, and run -block does not start"
	switch {
	case f.LSMs != nil && !slices.Contains(f.LSMs, lsmOfBlocking):
		c.Status = StatusWarn
		c.Detail = "not possible here: the BPF security module is not active, which takes CONFIG_BPF_LSM and bpf in the lsm= parameter of the kernel" + without
	case f.Block == ProbeSupported:
		c.Status, c.Detail = StatusOK, "possible: the BPF security module is active and the kernel accepts the programs that refuse an execution"
	case f.Block == ProbeNeedsPrivileges:
		c.Status, c.Detail = StatusUnknown, "not checked: needs privileges"
	case f.BlockError != "":
		c.Status, c.Detail = StatusWarn, "not possible here: "+strconv.QuoteToASCII(f.BlockError)+without
	default:
		c.Status, c.Detail = StatusUnknown, "not checked"
	}
	return c
}

// checkCgroupV2 warns when the unified control group hierarchy is not mounted.
// The sensor runs without it, but the names of the groups are how a process is
// tied to its container.
func checkCgroupV2(p Presence) Check {
	c := Check{ID: "cgroup2", Title: "Unified cgroup hierarchy"}
	switch p {
	case Present:
		c.Status, c.Detail = StatusOK, "mounted"
	case Absent:
		c.Status = StatusWarn
		c.Detail = "not mounted; the sensor runs, but it cannot tell which container a process is in"
	default:
		c.Status, c.Detail = StatusUnknown, "could not read /proc/self/mountinfo"
	}
	return c
}

// checkHook fails for a missing hook the sensor needs and warns for one that
// only a planned detection needs.
func checkHook(h Hook, p Presence) Check {
	name := strings.TrimPrefix(h.Name, "btf_trace_")
	c := Check{ID: "hook." + name, Title: "Hook " + name}
	switch {
	case p == Present:
		c.Status, c.Detail = StatusOK, h.Name+" is in the kernel BTF"
	case p == Absent && h.Required:
		c.Status, c.Detail = StatusFail, h.Name+" is not in the kernel BTF and the sensor needs it"
	case p == Absent:
		c.Status, c.Detail = StatusWarn, h.Name+" is not in the kernel BTF; a planned detection needs it"
	default:
		c.Status, c.Detail = StatusUnknown, "could not search the kernel BTF for "+h.Name
	}
	return c
}

// checkPrograms reports whether the kernel accepted the sensor's own programs.
// It is the one check that proves the sensor loads here; the others explain
// why it would not.
func checkPrograms(r ProbeResult, kernelSaid string) Check {
	c := Check{ID: "programs", Title: "Sensor programs"}
	switch {
	case r == ProbeSupported:
		c.Status, c.Detail = StatusOK, "the kernel verifier accepts them"
	case r == ProbeNeedsPrivileges:
		c.Status, c.Detail = StatusUnknown, "not checked: needs privileges"
	case r == ProbeUnsupported:
		c.Status, c.Detail = StatusFail, "this kernel cannot load them: "+strconv.QuoteToASCII(kernelSaid)
	case kernelSaid != "":
		c.Status, c.Detail = StatusFail, "the kernel refused them: "+strconv.QuoteToASCII(kernelSaid)
	default:
		c.Status, c.Detail = StatusUnknown, "not checked"
	}
	return c
}

// checkProbe reports a feature the kernel was asked for.
func checkProbe(id, title string, r ProbeResult) Check {
	c := Check{ID: id, Title: title}
	switch r {
	case ProbeSupported:
		c.Status, c.Detail = StatusOK, "supported by the kernel"
	case ProbeUnsupported:
		c.Status, c.Detail = StatusFail, "not supported by the kernel"
	case ProbeNeedsPrivileges:
		c.Status, c.Detail = StatusUnknown, "not checked: needs privileges"
	default:
		c.Status, c.Detail = StatusUnknown, "not checked: the probe failed"
	}
	return c
}
