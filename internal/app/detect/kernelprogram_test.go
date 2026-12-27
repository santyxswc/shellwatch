/*
 * @file kernelprogram_test.go
 * @brief Tests of K2: which BPF programs that the kernel took are a finding and how severe, by their type and by
 *        the program that loaded them, and what the engine does with them.
 * @author Santiago Caicedo
 */

package detect

import (
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

func TestEveryKnownTypeOfProgramHasAReach(t *testing.T) {
	for kind := domain.BPFSocketFilter; kind <= domain.BPFNetfilter; kind++ {
		if reachOf(kind) == reachUnknown {
			t.Errorf("type %d (%s) has no reach", kind, domain.BPFTypeName(kind))
		}
		if name := domain.BPFTypeName(kind); name == "" || strings.HasPrefix(name, "type ") {
			t.Errorf("type %d has no name: %q", kind, name)
		}
	}
	for _, kind := range []uint32{0, domain.BPFNetfilter + 1, 4000} {
		if reachOf(kind) != reachUnknown {
			t.Errorf("type %d is known", kind)
		}
	}
}

func TestWhichProgramsAreAFinding(t *testing.T) {
	tests := []struct {
		name      string
		kind      uint32
		owner     uint32
		mode      uint32
		thread    bool
		contained bool
		severity  Severity // zero when there is no finding
		says      string
	}{
		{name: "a socket filter", kind: domain.BPFSocketFilter, mode: trustedMode},
		{name: "a socket filter of a program that anybody can change", kind: domain.BPFSocketFilter, mode: 0o100777},
		{name: "a socket filter in a container", kind: domain.BPFSocketFilter, mode: trustedMode, contained: true},
		{name: "the devices of a control group", kind: domain.BPFCgroupDevice, mode: trustedMode, contained: true},
		{name: "the packets of a control group", kind: domain.BPFCgroupSKB, mode: trustedMode},
		{name: "a program that its loader runs", kind: domain.BPFSyscall, mode: trustedMode},
		{name: "a kprobe", kind: domain.BPFKprobe, mode: trustedMode, severity: SeverityMedium, says: "reads the memory of the kernel and of every process: kprobe"},
		{name: "a tracing program", kind: domain.BPFTracing, mode: trustedMode, severity: SeverityMedium, says: "tracing"},
		{name: "a security hook", kind: domain.BPFLSM, mode: trustedMode, severity: SeverityMedium, says: "lsm"},
		{name: "a program for a network device", kind: domain.BPFXDP, mode: trustedMode, severity: SeverityMedium, says: "the packets of the whole machine: xdp"},
		{name: "a classifier", kind: domain.BPFSchedCls, mode: trustedMode, severity: SeverityMedium, says: "sched_cls"},
		{name: "a type that the sensor does not know", kind: 77, mode: trustedMode, severity: SeverityMedium, says: "does not know, number 77"},
		{name: "a kprobe of a program of another user", kind: domain.BPFKprobe, owner: 1000, mode: trustedMode, severity: SeverityHigh, says: "somebody other than root can change"},
		{name: "a kprobe of a program that its group can write", kind: domain.BPFKprobe, mode: 0o100775, severity: SeverityHigh, says: "somebody other than root can change"},
		{name: "a kprobe in a container", kind: domain.BPFKprobe, mode: trustedMode, contained: true, severity: SeverityHigh, says: "inside a container"},
		{name: "a kprobe of the kernel itself", kind: domain.BPFKprobe, thread: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &domain.BPFProgram{ID: 9, Type: tt.kind, Name: "prog"}
			b.ExeOwner, b.ExeMode, b.KernelThread = tt.owner, tt.mode, tt.thread
			f, ok := kernelProgram(b, tt.contained)
			if !ok {
				if tt.severity != 0 {
					t.Fatalf("no finding, want %s", tt.severity)
				}
				return
			}
			if f.rule != KernelProgram || f.severity != tt.severity {
				t.Fatalf("finding %s by %s, want %s by %s: %q", f.severity, f.rule, tt.severity, KernelProgram, f.reasons)
			}
			if !strings.Contains(strings.Join(f.reasons, "\n"), tt.says) {
				t.Errorf("reasons %q, want one that says %q", f.reasons, tt.says)
			}
		})
	}
}

// bpfEv returns a BPF program that the process of an earlier event loaded.
func bpfEv(k domain.ProcKey, b *domain.BPFProgram) domain.Event {
	b.Process = domain.Process{Key: k, Parent: initKey, Comm: "loader", Exe: loaderFile, ExeMode: trustedMode, Stdio: quiet}
	return domain.Event{Kind: domain.KindBPF, BootNs: 9000, BPF: b}
}

func TestTheAlertOfK2CarriesTheProgram(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), loader(otherKey))

	a := s.one(t, bpfEv(otherKey, &domain.BPFProgram{ID: 5, Type: domain.BPFTracing, Name: "hide", AttachTo: "filldir64"}))

	if a.Rule != KernelProgram || a.Severity != SeverityMedium || a.Change != Opened || a.Trigger != domain.KindBPF {
		t.Errorf("rule %s, severity %s, change %s on %s", a.Rule, a.Severity, a.Change, a.Trigger)
	}
	if a.BPF == nil || a.BPF.ID != 5 || a.BPF.AttachTo != "filldir64" || a.Module != nil {
		t.Errorf("program %+v and module %+v, want the program alone", a.BPF, a.Module)
	}
	if got := KernelProgram.Info().Name; got != "kernel-program" {
		t.Errorf("Info().Name = %q", got)
	}
}

func TestProgramsThatSeeOnlyTheirOwnRaiseNothing(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), loader(otherKey))
	for _, kind := range []uint32{domain.BPFSocketFilter, domain.BPFCgroupSKB, domain.BPFCgroupDevice, domain.BPFCgroupSockAddr} {
		s.none(t, bpfEv(otherKey, &domain.BPFProgram{ID: kind, Type: kind}))
	}
	s.check(t, Stats{}, 0)
}

func TestTheProgramsOfOneLoaderAreOneIncident(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), loader(otherKey))
	// A tool loads many programs. The first is the alert.
	s.one(t, bpfEv(otherKey, &domain.BPFProgram{ID: 1, Type: domain.BPFKprobe}))
	for id := uint32(2); id < 40; id++ {
		s.none(t, bpfEv(otherKey, &domain.BPFProgram{ID: id, Type: domain.BPFTracing}))
	}
	if st := s.engine.Stats(); st.Alerts != 1 || st.Opened != 1 || st.Signals != 39 {
		t.Errorf("Stats() = %+v, want one alert in one incident for 39 signals", st)
	}
}
