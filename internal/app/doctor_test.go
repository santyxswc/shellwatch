/*
 * @file doctor_test.go
 * @brief Tests of the diagnosis: every check and the overall verdict.
 * @author Santiago Caicedo
 */

package app

import (
	"strings"
	"testing"
)

// goodHost returns the facts of a machine where everything passes.
func goodHost() HostFacts {
	disabled := 2
	hooks := make(map[string]Presence)
	for _, h := range Hooks() {
		hooks[h.Name] = Present
	}
	return HostFacts{
		Machine:                 "x86_64",
		KernelRelease:           "6.12.123",
		BTF:                     Present,
		CapEff:                  1<<capBPF | 1<<capPerfmon,
		CapEffKnown:             true,
		Lockdown:                LockdownNone,
		UnprivilegedBPFDisabled: &disabled,
		LSMs:                    []string{"capability", "bpf"},
		CgroupV2:                Present,
		Hooks:                   hooks,
		RingBuf:                 ProbeSupported,
		Tracing:                 ProbeSupported,
		Programs:                ProbeSupported,
		Block:                   ProbeSupported,
	}
}

// find returns the check with the given id.
func find(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %q", id)
	return Check{}
}

func TestDiagnoseGoodHost(t *testing.T) {
	r := Diagnose(goodHost())
	if !r.CanRun {
		t.Error("CanRun = false")
	}
	seen := make(map[string]bool)
	for _, c := range r.Checks {
		if c.Status != StatusOK || c.Title == "" || c.Detail == "" || seen[c.ID] {
			t.Errorf("check = %+v", c)
		}
		seen[c.ID] = true
	}
	if len(r.Checks) != 20 {
		t.Errorf("%d checks, want 20", len(r.Checks))
	}
}

func TestDiagnoseNothingKnown(t *testing.T) {
	for _, c := range Diagnose(HostFacts{}).Checks {
		if c.Status != StatusUnknown {
			t.Errorf("check %s = %s, want unknown", c.ID, c.Status)
		}
	}
}

func TestDiagnoseChecks(t *testing.T) {
	release := func(s string) func(*HostFacts) { return func(f *HostFacts) { f.KernelRelease = s } }
	caps := func(v uint64) func(*HostFacts) { return func(f *HostFacts) { f.CapEff = v } }
	hook := func(name string, p Presence) func(*HostFacts) { return func(f *HostFacts) { f.Hooks[name] = p } }

	tests := []struct {
		name   string
		change func(*HostFacts)
		id     string
		status Status
		detail string
	}{
		{"arm64", func(f *HostFacts) { f.Machine = "aarch64" }, "arch", StatusOK, "arm64"},
		{"32-bit arm", func(f *HostFacts) { f.Machine = "armv7l" }, "arch", StatusFail, `only x86-64 and arm64 are supported, this machine is "armv7l"`},
		{"risc-v", func(f *HostFacts) { f.Machine = "riscv64" }, "arch", StatusFail, `"riscv64"`},
		{
			"arm64 on a kernel that x86-64 accepts",
			func(f *HostFacts) { f.Machine, f.KernelRelease = "aarch64", "6.1.0-28-arm64" },
			"kernel", StatusFail, `"6.1.0-28-arm64" is older than 6.4, the first kernel that attaches a program to a kernel function on arm64`,
		},
		{
			"arm64 on the last kernel that cannot",
			func(f *HostFacts) { f.Machine, f.KernelRelease = "aarch64", "6.3.13" },
			"kernel", StatusFail, "older than 6.4",
		},
		{
			"arm64 on the first kernel that can",
			func(f *HostFacts) { f.Machine, f.KernelRelease = "aarch64", "6.4.0" },
			"kernel", StatusOK, "is 6.4 or newer",
		},
		{
			"arm64 on the kernel of a runner",
			func(f *HostFacts) { f.Machine, f.KernelRelease = "aarch64", "6.17.0-1010-azure" },
			"kernel", StatusOK, "is 6.4 or newer",
		},
		{"x86-64 on a kernel that arm64 refuses", release("6.1.0-28-amd64"), "kernel", StatusOK, "is 5.15 or newer"},
		{"hostile machine", func(f *HostFacts) { f.Machine = "a\x1b[2J\u202e" }, "arch", StatusFail, `"a\x1b[2J\u202e"`},
		{"ubuntu", release("5.15.0-91-generic"), "kernel", StatusOK, ""},
		{"arch linux", release("7.3.9-arch1-1"), "kernel", StatusOK, ""},
		{"release candidate", release("6.1.0-rc3+"), "kernel", StatusOK, ""},
		{"two numbers", release("6.0"), "kernel", StatusOK, ""},
		{"old minor", release("5.14.0"), "kernel", StatusFail, "older than 5.15"},
		{"old major", release("4.19.300"), "kernel", StatusFail, "older"},
		{"garbage", release("linux"), "kernel", StatusUnknown, "could not parse"},
		{"one number", release("6"), "kernel", StatusUnknown, ""},
		{"overflow", release("99999999999999999999.1"), "kernel", StatusUnknown, ""},
		{"escape in release", release("6.1\n\x1b[31m"), "kernel", StatusUnknown, `\n\x1b`},
		{"no btf", func(f *HostFacts) { f.BTF = Absent }, "btf", StatusFail, "missing"},
		{"sys admin", caps(1 << capSysAdmin), "privileges", StatusOK, "CAP_SYS_ADMIN"},
		{"no caps", caps(0), "privileges", StatusFail, "missing CAP_BPF and CAP_PERFMON"},
		{"only bpf", caps(1 << capBPF), "privileges", StatusFail, "missing CAP_PERFMON;"},
		{"only perfmon", caps(1 << capPerfmon), "privileges", StatusFail, "missing CAP_BPF;"},
		{"no lockdown", func(f *HostFacts) { f.Lockdown = LockdownAbsent }, "lockdown", StatusOK, "not built in"},
		{"integrity", func(f *HostFacts) { f.Lockdown = LockdownIntegrity }, "lockdown", StatusOK, "integrity"},
		{"confidentiality", func(f *HostFacts) { f.Lockdown = LockdownConfidentiality }, "lockdown", StatusFail, "forbids"},
		{"no bpf lsm", func(f *HostFacts) { f.LSMs = []string{"yama"} }, "lsm", StatusOK, `active: "yama"`},
		{"blocking without the bpf lsm", func(f *HostFacts) { f.LSMs = []string{"yama"} }, "blocking", StatusWarn, "CONFIG_BPF_LSM and bpf in the lsm= parameter"},
		{"blocking is possible", func(*HostFacts) {}, "blocking", StatusOK, "possible"},
		{"blocking not checked for lack of privileges", func(f *HostFacts) { f.Block = ProbeNeedsPrivileges }, "blocking", StatusUnknown, "needs privileges"},
		{"blocking not tried", func(f *HostFacts) { f.Block = ProbeFailed }, "blocking", StatusUnknown, "not checked"},
		{
			"blocking programs refused by the kernel",
			func(f *HostFacts) { f.Block, f.BlockError = ProbeFailed, "no BTF for the hook\x1b[2J" },
			"blocking", StatusWarn, `"no BTF for the hook\x1b[2J"; the sensor detects without it`,
		},
		{
			"blocking with an unreadable list and a kernel that says no",
			func(f *HostFacts) { f.LSMs, f.Block, f.BlockError = nil, ProbeFailed, "the list cannot be read" },
			"blocking", StatusWarn, "the list cannot be read",
		},
		{"no cgroup2", func(f *HostFacts) { f.CgroupV2 = Absent }, "cgroup2", StatusWarn, "which container"},
		{"unknown cgroup2", func(f *HostFacts) { f.CgroupV2 = PresenceUnknown }, "cgroup2", StatusUnknown, "mountinfo"},
		{"required cgroup typedef", hook("btf_trace_cgroup_mkdir", Absent), "hook.cgroup_mkdir", StatusFail, "needs it"},
		{"required typedef", hook("btf_trace_sched_process_exec", Absent), "hook.sched_process_exec", StatusFail, "needs it"},
		{"required func", hook("bpf_iter_task", Absent), "hook.bpf_iter_task", StatusFail, "needs it"},
		{"planned func", hook("commit_creds", Absent), "hook.commit_creds", StatusWarn, "planned"},
		{"no ring buffer", func(f *HostFacts) { f.RingBuf = ProbeUnsupported }, "feature.ringbuf", StatusFail, "not supported"},
		{"unprivileged probe", func(f *HostFacts) { f.Tracing = ProbeNeedsPrivileges }, "feature.tracing", StatusUnknown, "not checked: needs privileges"},
		{"failed probe", func(f *HostFacts) { f.Tracing = ProbeFailed }, "feature.tracing", StatusUnknown, "probe failed"},
		{"programs not loaded for lack of privileges", func(f *HostFacts) { f.Programs = ProbeNeedsPrivileges }, "programs", StatusUnknown, "needs privileges"},
		{"programs not tried", func(f *HostFacts) { f.Programs = ProbeFailed }, "programs", StatusUnknown, "not checked"},
		{
			"programs refused by the verifier",
			func(f *HostFacts) { f.Programs, f.ProgramsError = ProbeFailed, "invalid mem access\x1b[2J" },
			"programs", StatusFail, `refused them: "invalid mem access\x1b[2J"`,
		},
		{
			"programs on a kernel that cannot load them",
			func(f *HostFacts) { f.Programs, f.ProgramsError = ProbeUnsupported, "not supported" },
			"programs", StatusFail, "cannot load them",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			facts := goodHost()
			tt.change(&facts)
			r := Diagnose(facts)
			c := find(t, r, tt.id)
			if c.Status != tt.status || !strings.Contains(c.Detail, tt.detail) {
				t.Errorf("check = %s %q, want %s containing %q", c.Status, c.Detail, tt.status, tt.detail)
			}
			if r.CanRun != (tt.status != StatusFail) {
				t.Errorf("CanRun = %v with a check %s", r.CanRun, c.Status)
			}
		})
	}
}
