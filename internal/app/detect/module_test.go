/*
 * @file module_test.go
 * @brief Tests of K1: which modules that the kernel took are a finding and how severe, and what the engine does
 *        with them, in a container and with an exception that names the program that loaded them.
 * @author Santiago Caicedo
 */

package detect

import (
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// loaderFile is the program that loads in the tests of kernel code.
var loaderFile = domain.FileID{Dev: 8, Ino: 900}

// keptModule returns a module as one of the kernel is: read from a file of
// root that is kept with the others, with no mark.
func keptModule() *domain.Module {
	return &domain.Module{
		Name: "lab", Release: "6.12.0", FromFile: true, Kept: true,
		File: domain.FileID{Dev: 8, Ino: 77}, Mode: 0o100644, DirMode: 0o040755,
		Path: "/usr/lib/modules/6.12.0/extra/lab.ko",
	}
}

func TestWhichModulesAreAFinding(t *testing.T) {
	tests := []struct {
		name      string
		change    func(m *domain.Module)
		contained bool
		severity  Severity // zero when there is no finding
		says      string   // what one of the reasons has to say
	}{
		{name: "a module of the kernel, kept with the others", change: func(*domain.Module) {}},
		{name: "the same one in a container", change: func(*domain.Module) {}, contained: true},
		{
			name:     "an out-of-tree module, kept with the others",
			change:   func(m *domain.Module) { m.Taints = domain.TaintOutOfTree },
			severity: SeverityLow, says: "out-of-tree",
		},
		{
			name:     "one with no signature that the kernel trusts",
			change:   func(m *domain.Module) { m.Taints, m.SigChecked = domain.TaintUnsigned, true },
			severity: SeverityLow, says: "no signature on it that it trusts",
		},
		{
			name:     "an out-of-tree module in a container",
			change:   func(m *domain.Module) { m.Taints = domain.TaintOutOfTree },
			severity: SeverityHigh, contained: true, says: "inside a container",
		},
		{
			name: "a module that the kernel verified, from anywhere",
			change: func(m *domain.Module) {
				m.SigChecked, m.Signed, m.Kept, m.Taints = true, true, false, domain.TaintOutOfTree
				m.DirMode = 0o041777
			},
		},
		{
			name: "a module that the kernel verified, from memory, in a container",
			change: func(m *domain.Module) {
				*m = domain.Module{Name: "lab", FromMemory: true, SigChecked: true, Signed: true}
			},

			contained: true,
		},
		{
			name: "a module with a signature, forced in",
			change: func(m *domain.Module) {
				m.SigChecked, m.Signed, m.Taints = true, true, domain.TaintForced
			},
			severity: SeverityLow, says: "forced in",
		},
		{
			name:     "a file that is not with the modules of the kernel",
			change:   func(m *domain.Module) { m.Kept = false },
			severity: SeverityHigh, says: "not among the modules of the running kernel",
		},
		{
			name:     "a file of another user",
			change:   func(m *domain.Module) { m.Owner = 1000 },
			severity: SeverityHigh, says: "somebody else decides what runs in the kernel",
		},
		{
			name:     "a file that everybody can write",
			change:   func(m *domain.Module) { m.Mode = 0o100666 },
			severity: SeverityHigh, says: "somebody else decides what runs in the kernel",
		},
		{
			name:     "a tree of modules under a directory of everybody",
			change:   func(m *domain.Module) { m.DirMode = 0o041777 },
			severity: SeverityHigh, says: "somebody else can put another file there",
		},
		{
			name:     "a directory of another user",
			change:   func(m *domain.Module) { m.DirOwner = 1000 },
			severity: SeverityHigh, says: "somebody else can put another file there",
		},
		{
			name:     "a file in memory",
			change:   func(m *domain.Module) { m.Nameless, m.Anonymous, m.Kept, m.Path = true, true, false, "" },
			severity: SeverityHigh, says: "memfd_create",
		},
		{
			name:     "a file that was removed",
			change:   func(m *domain.Module) { m.Nameless = true },
			severity: SeverityHigh, says: "no name in any directory",
		},
		{
			name: "an out-of-tree module from memory",
			change: func(m *domain.Module) {
				*m = domain.Module{Name: "lab", FromMemory: true, Taints: domain.TaintOutOfTree}
			},
			severity: SeverityMedium, says: "from its own memory",
		},
		{
			name:     "a module with no mark from memory",
			change:   func(m *domain.Module) { *m = domain.Module{Name: "lab", FromMemory: true} },
			severity: SeverityLow, says: "verified no signature",
		},
		{
			name:     "a module with no mark from memory, in a container",
			change:   func(m *domain.Module) { *m = domain.Module{Name: "lab", FromMemory: true} },
			severity: SeverityHigh, contained: true, says: "inside a container",
		},
		{
			name:     "a module that nobody saw being read",
			change:   func(m *domain.Module) { *m = domain.Module{Name: "lab", Taints: domain.TaintOutOfTree} },
			severity: SeverityMedium, says: "did not see where",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := keptModule()
			tt.change(m)
			f, ok := foreignModule(m, tt.contained)
			if !ok {
				if tt.severity != 0 {
					t.Fatalf("no finding, want %s", tt.severity)
				}
				return
			}
			if f.rule != ForeignModule || f.severity != tt.severity {
				t.Fatalf("finding %s by %s, want %s by %s: %q", f.severity, f.rule, tt.severity, ForeignModule, f.reasons)
			}
			if f.reasons[0] != "it put the module lab into the running kernel" {
				t.Errorf("the first reason is %q", f.reasons[0])
			}
			if !strings.Contains(strings.Join(f.reasons, "\n"), tt.says) {
				t.Errorf("reasons %q, want one that says %q", f.reasons, tt.says)
			}
		})
	}
}

// loader returns the execution of a program of root that will load, by a
// child of the first process, outside every container.
func loader(k domain.ProcKey) domain.Event {
	ev := running(execEv(k, initKey, "/usr/bin/insmod", quiet), loaderFile)
	ev.Exec.CgroupID = 0
	return ev
}

// moduleEv returns a module that the process of an earlier event loaded.
func moduleEv(k domain.ProcKey, m *domain.Module) domain.Event {
	m.Process = domain.Process{Key: k, Parent: initKey, Comm: "insmod", Exe: loaderFile, ExeMode: trustedMode, Stdio: quiet}
	return domain.Event{Kind: domain.KindModule, BootNs: 9000, Module: m}
}

// outOfTree returns an out-of-tree module from the memory of the process.
func outOfTree(name string) *domain.Module {
	return &domain.Module{Name: name, FromMemory: true, Taints: domain.TaintOutOfTree}
}

func TestTheAlertOfK1CarriesTheModule(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), loader(otherKey))

	a := s.one(t, moduleEv(otherKey, outOfTree("lab")))

	if a.Rule != ForeignModule || a.Severity != SeverityMedium || a.Change != Opened || a.Trigger != domain.KindModule {
		t.Errorf("rule %s, severity %s, change %s on %s", a.Rule, a.Severity, a.Change, a.Trigger)
	}
	if a.Module == nil || a.Module.Name != "lab" || a.BPF != nil {
		t.Errorf("module %+v and program %+v, want the module lab alone", a.Module, a.BPF)
	}
	if a.Process.Key != otherKey || a.Filename != "/usr/bin/insmod" {
		t.Errorf("process %+v of file %q, want the loader", a.Process.Key, a.Filename)
	}
	if got := ForeignModule.Info().Name; got != "foreign-module" {
		t.Errorf("Info().Name = %q", got)
	}
}

func TestAModuleOfTheKernelRaisesNothing(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), loader(otherKey))
	s.none(t, moduleEv(otherKey, keptModule()))
	s.check(t, Stats{}, 0)
}

func TestAModuleLoadedInAContainerIsHigh(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	// A child of the shell of the prelude, which is in a container.
	s.none(t, running(execEv(kidKey, shKey, "/usr/bin/insmod", quiet), loaderFile))
	m := keptModule()
	m.Taints = domain.TaintOutOfTree

	a := s.one(t, moduleEv(kidKey, m))

	if a.Severity != SeverityHigh || a.Container != containerID {
		t.Errorf("severity %s in container %q, want high in %q", a.Severity, a.Container, containerID)
	}
}

func TestAnotherModuleIsNotARepeatOfTheFirst(t *testing.T) {
	s := routineSensor(t)
	for n, name := range []string{"one", "two", "three", "four", "five"} {
		k := key(uint32(4000+n), uint64(4000+n)) //nolint:gosec // small test numbers
		s.none(t, loader(k))
		m := keptModule()
		m.Name, m.Taints = name, domain.TaintOutOfTree
		ev := moduleEv(k, m)
		ev.BootNs = uint64(10 * (n + 1)) //nolint:gosec // small test numbers
		a := s.one(t, ev)
		if a.Severity != SeverityLow || a.Module.Name != name {
			t.Fatalf("module %s: %s about %s", name, a.Severity, a.Module.Name)
		}
		s.none(t, exitEv(k))
	}
}

// loaderBelowInit returns an exception for a rule of kernel code that names
// the loader below the first process.
func loaderBelowInit(t *testing.T, rule Rule) *Exceptions {
	t.Helper()
	return exceptionSet(t, Exception{
		ID: "loader", Rule: rule, Reason: "the machine is known to load this",
		Executable:   Image{File: loaderFile, Path: "/usr/bin/insmod"},
		DescendsFrom: &Image{File: runnerFile, Path: "/sbin/init"},
	})
}

func TestAnExceptionForKernelCodeNamesTheProgramThatLoads(t *testing.T) {
	program := func() domain.Event {
		return bpfEv(otherKey, &domain.BPFProgram{ID: 5, Type: domain.BPFKprobe, Name: "watch"})
	}
	module := func() domain.Event { return moduleEv(otherKey, outOfTree("lab")) }
	tests := []struct {
		name     string
		rule     Rule
		load     func() domain.Event
		loader   func() domain.Event
		excepted bool
	}{
		{name: "a module, and its rule", rule: ForeignModule, load: module, loader: func() domain.Event { return loader(otherKey) }, excepted: true},
		{name: "a module, and the rule of programs", rule: KernelProgram, load: module, loader: func() domain.Event { return loader(otherKey) }},
		{name: "a program, and its rule", rule: KernelProgram, load: program, loader: func() domain.Event { return loader(otherKey) }, excepted: true},
		{name: "a program, and the rule of modules", rule: ForeignModule, load: program, loader: func() domain.Event { return loader(otherKey) }},
		// What the kernel side says about the process at the load is what counts.
		{name: "another loader", rule: ForeignModule, load: func() domain.Event {
			ev := module()
			ev.Module.Exe = otherFile
			return ev
		}, loader: func() domain.Event {
			ev := running(execEv(otherKey, initKey, "/usr/bin/python3", quiet), otherFile)
			ev.Exec.CgroupID = 0
			return ev
		}},
		{name: "the loader, changed so that its group can write it", rule: ForeignModule, load: func() domain.Event {
			ev := module()
			ev.Module.ExeMode = 0o100775
			return ev
		}, loader: func() domain.Event {
			ev := loader(otherKey)
			ev.Exec.ExeMode = 0o100775
			return ev
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := loaderBelowInit(t, tt.rule)
			s := newSensor(Options{Exceptions: x})
			first := running(snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), runnerFile)
			first.Snapshot.CgroupID = 0
			s.none(t, first, tt.loader())
			got := s.apply(tt.load())
			if excepted := len(got) == 0; excepted != tt.excepted {
				t.Errorf("alerts = %+v, excepted %v, want %v", got, excepted, tt.excepted)
			}
			if hits := x.Hits(); (hits[0].Count == 1) != tt.excepted {
				t.Errorf("hits = %+v", hits)
			}
		})
	}
}

func TestARecordingFromBeforeKernelCodeStillPlays(t *testing.T) {
	s := newSensor(Options{})
	// An event of a kind with nothing in it is what a mangled recording gives.
	s.none(t, domain.Event{Kind: domain.KindModule}, domain.Event{Kind: domain.KindBPF})
	s.none(t, domain.Event{Kind: domain.KindModule, Module: &domain.Module{Name: "lab"}})
	s.check(t, Stats{}, 0)
}
