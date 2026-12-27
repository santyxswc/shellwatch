//go:build linux && (amd64 || arm64)

/*
 * @file kernelcode_kernel_test.go
 * @brief Integration tests of the code that is put into the kernel: a copy of the test binary loads the module of
 *        the lab and small BPF programs in every way there is, and what the kernel side says about each, and what
 *        the engine raises, is checked. See ADR 0027.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
	"github.com/santyxswc/shellwatch/test/labmodule"
)

// loadEnv names what a copy of this test binary is to put into the kernel, and
// loadFileEnv the file of the module, when it is one. See TestMain.
const (
	loadEnv     = "SHELLWATCH_TEST_LOAD"
	loadFileEnv = "SHELLWATCH_TEST_LOAD_FILE"
)

// The ways a copy of the test binary loads a module.
const (
	loadModuleFile    = "module-file"    // finit_module, with the file opened by its path
	loadModuleMemory  = "module-memory"  // init_module, with what was read from the file
	loadModuleMemfd   = "module-memfd"   // finit_module, with a file of memfd_create
	loadModuleRemoved = "module-removed" // finit_module, with a copy that was removed while it was open
)

// The BPF programs that a copy of the test binary loads. Each is two
// instructions that return zero, of the type that the name says.
const (
	bpfKprobe       = "bpf-kprobe"
	bpfTracepoint   = "bpf-tracepoint"
	bpfRawTP        = "bpf-raw-tracepoint"
	bpfFentry       = "bpf-fentry" // for the function commit_creds
	bpfLSM          = "bpf-lsm"    // for the hook file_open
	bpfXDP          = "bpf-xdp"
	bpfSchedCls     = "bpf-sched-cls"
	bpfSocket       = "bpf-socket"
	bpfCgroupSKB    = "bpf-cgroup-skb"
	bpfCgroupDevice = "bpf-cgroup-device"
	bpfFunctions    = "bpf-functions" // a kprobe program with a second function in it
	bpfRefused      = "bpf-refused"   // a program that the verifier does not accept
	bpfClassic      = "bpf-classic"   // a classic filter, given to a socket with setsockopt
	bpfAsked        = "bpf-asked"     // no load: a descriptor for a program that is there, by its number
)

// labProgram is the name that the copy gives every BPF program it loads.
const labProgram = "sw_lab_program"

// testModule is the name of the module that these tests load. It is not the
// one of the lab, which other tests may have loaded.
const testModule = "shellwatch_load"

// useLoad puts something into the kernel in one of those ways, takes it out
// again and ends the process.
func useLoad(how, file string) {
	runtime.LockOSThread()
	fail := func(doing string, err error) {
		fmt.Fprintf(os.Stderr, "%s: %s: %v\n", how, doing, err)
		os.Exit(1)
	}
	must := func(doing string, err error) {
		if err != nil {
			fail(doing, err)
		}
	}
	if strings.HasPrefix(how, "module-") {
		must("load the module", loadModule(how, file))
		name := strings.TrimSuffix(filepath.Base(file), ".ko")
		must("unload the module", unix.DeleteModule(name, unix.O_NONBLOCK))
		os.Exit(0)
	}
	if how == bpfClassic {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		must("socket", err)
		// One instruction: accept the packet.
		accept := []unix.SockFilter{{Code: 0x06, K: 0xffff}}
		must("attach the filter", unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
			&unix.SockFprog{Len: 1, Filter: &accept[0]}))
		os.Exit(0)
	}
	if how == bpfAsked {
		id, err := strconv.ParseUint(file, 10, 32)
		must("read the number of the program", err)
		prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
		must("ask for the program", err)
		must("close the program", prog.Close())
		os.Exit(0)
	}
	prog, err := ebpf.NewProgram(labSpec(how))
	if how == bpfRefused {
		if err == nil {
			fail("load", errors.New("the kernel took a program that reads a register nobody wrote"))
		}
		os.Exit(0)
	}
	must("load the program", err)
	must("close the program", prog.Close())
	os.Exit(0)
}

// loadModule has the kernel take the module in a file, in one of the ways.
func loadModule(how, file string) error {
	data, err := os.ReadFile(file) //nolint:gosec // a file that the test built
	if err != nil {
		return err
	}
	var fd int
	switch how {
	case loadModuleMemory:
		return unix.InitModule(data, "")
	case loadModuleFile:
		fd, err = unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	case loadModuleRemoved:
		// Under another name, so that the file of the test stays.
		gone := file + ".gone"
		if err = os.WriteFile(gone, data, 0o600); err != nil {
			return err
		}
		if fd, err = unix.Open(gone, unix.O_RDONLY|unix.O_CLOEXEC, 0); err == nil {
			err = os.Remove(gone)
		}
	case loadModuleMemfd:
		if fd, err = unix.MemfdCreate("module", unix.MFD_CLOEXEC); err == nil {
			_, err = unix.Write(fd, data)
		}
	default:
		return fmt.Errorf("there is no way %q", how)
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // nothing was written through it that matters
	return unix.FinitModule(fd, "", 0)
}

// labSpec returns the BPF program that a way names.
func labSpec(how string) *ebpf.ProgramSpec {
	spec := &ebpf.ProgramSpec{
		Name:    labProgram,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
	switch how {
	case bpfKprobe:
		spec.Type = ebpf.Kprobe
	case bpfTracepoint:
		spec.Type = ebpf.TracePoint
	case bpfRawTP:
		spec.Type = ebpf.RawTracepoint
	case bpfFentry:
		spec.Type, spec.AttachType, spec.AttachTo = ebpf.Tracing, ebpf.AttachTraceFEntry, "commit_creds"
	case bpfLSM:
		spec.Type, spec.AttachType, spec.AttachTo = ebpf.LSM, ebpf.AttachLSMMac, "file_open"
	case bpfXDP:
		spec.Type = ebpf.XDP
		// An XDP program says what to do with the packet: let it through.
		spec.Instructions[0] = asm.Mov.Imm(asm.R0, 2)
	case bpfSchedCls:
		spec.Type = ebpf.SchedCLS
	case bpfSocket:
		spec.Type = ebpf.SocketFilter
	case bpfCgroupSKB:
		spec.Type, spec.AttachType = ebpf.CGroupSKB, ebpf.AttachCGroupInetIngress
		spec.Instructions[0] = asm.Mov.Imm(asm.R0, 1)
	case bpfCgroupDevice:
		spec.Type, spec.AttachType = ebpf.CGroupDevice, ebpf.AttachCGroupDevice
		spec.Instructions[0] = asm.Mov.Imm(asm.R0, 1)
	case bpfFunctions:
		spec.Type = ebpf.Kprobe
		spec.Instructions = asm.Instructions{
			asm.Call.Label("second"),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("second"),
			asm.Return(),
		}
	case bpfRefused:
		spec.Type = ebpf.Kprobe
		spec.Instructions = asm.Instructions{
			asm.Mov.Reg(asm.R0, asm.R5),
			asm.Return(),
		}
	}
	return spec
}

// loading returns the command of a copy of a program of the tests that puts
// something into the kernel. self is the copy to run: the test binary itself
// when it is empty.
func loading(t *testing.T, self, how, file string) *exec.Cmd {
	t.Helper()
	if self == "" {
		var err error
		if self, err = os.Executable(); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), loadEnv+"="+how, loadFileEnv+"="+file)
	cmd.Stderr = os.Stderr
	return cmd
}

// mustRun runs a command to its end and returns its pid. It fails the test
// when the command does: a copy that could not load what it was told to proves
// nothing about what the sensor says.
func mustRun(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v", strings.Join(cmd.Args, " "), err)
	}
	return cmd.Process.Pid
}

// requireModules skips a test that loads the module of the lab anywhere but in
// a throwaway machine.
func requireModules(t *testing.T) {
	t.Helper()
	requireKernel(t)
	if err := labmodule.Throwaway(); err != nil {
		t.Skipf("a module is loaded only in a virtual machine of the tests: %v", err)
	}
	if err := labmodule.Buildable(); err != nil {
		t.Skip(err)
	}
}

// release returns the release of the running kernel.
func release(t *testing.T) string {
	t.Helper()
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	return unix.ByteSliceToString(uts.Release[:])
}

// rootDir returns a new directory that is not under one where others write:
// the one for temporary files is of every user.
func rootDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/", "shellwatch-modules-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// keptDir returns a directory laid out as the one of the modules of the
// running kernel is, below another one.
func keptDir(t *testing.T, below string) string {
	t.Helper()
	dir := filepath.Join(below, "modules", release(t), "extra")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// built returns the path of the module of the tests, built in a directory.
func built(t *testing.T, dir string, inTree bool) string {
	t.Helper()
	object, err := labmodule.Build(dir, labmodule.Variant{Name: testModule, InTree: inTree})
	if err != nil {
		t.Fatal(err)
	}
	return object
}

// moduleOf returns the event of the module that a process loaded.
func (r *recorder) moduleOf(pid int) *domain.Module {
	r.t.Helper()
	return r.wait(fmt.Sprintf("module loaded by pid %d", pid), func(ev domain.Event) bool {
		return ev.Kind == domain.KindModule && ev.Module.Key.PID == pidOf(pid)
	}).Module
}

// programsOf returns the BPF programs with the name of the lab that a process
// is known to have loaded, once the process is over.
func (r *recorder) programsOf(pid int) []*domain.BPFProgram {
	r.t.Helper()
	r.exit(pid)
	var found []*domain.BPFProgram
	for _, ev := range r.seen {
		if ev.Kind == domain.KindBPF && ev.BPF.Key.PID == pidOf(pid) && ev.BPF.Name == labProgram {
			found = append(found, ev.BPF)
		}
	}
	return found
}

func TestAModuleIsReportedWithWhereItCameFrom(t *testing.T) {
	requireModules(t)
	temp := built(t, t.TempDir(), false)
	plain := built(t, rootDir(t), false)
	kept := built(t, keptDir(t, rootDir(t)), false)
	inTree := built(t, keptDir(t, rootDir(t)), true)
	// The same tree, where every user can write above it.
	keptInTemp := built(t, keptDir(t, t.TempDir()), false)
	// And a file of somebody else in a tree of root.
	foreign := built(t, keptDir(t, rootDir(t)), false)
	if err := os.Chown(foreign, nobodyUID, nobodyUID); err != nil {
		t.Fatal(err)
	}

	r := record(t, Options{})
	for _, tt := range []struct {
		name, how, file  string
		fromFile, memory bool
		nameless, anon   bool
		kept, loose      bool
		owner            uint32
		taints           uint64
	}{
		{name: "a file in the directory of temporary files", how: loadModuleFile, file: temp, fromFile: true, loose: true, taints: domain.TaintOutOfTree},
		{name: "a file in a directory of root", how: loadModuleFile, file: plain, fromFile: true, taints: domain.TaintOutOfTree},
		{name: "a file kept as the modules of the kernel are", how: loadModuleFile, file: kept, fromFile: true, kept: true, taints: domain.TaintOutOfTree},
		{name: "one that says it was built with the kernel", how: loadModuleFile, file: inTree, fromFile: true, kept: true},
		{name: "the same tree under a directory of every user", how: loadModuleFile, file: keptInTemp, fromFile: true, kept: true, loose: true, taints: domain.TaintOutOfTree},
		{name: "a file of another user", how: loadModuleFile, file: foreign, fromFile: true, kept: true, owner: nobodyUID, taints: domain.TaintOutOfTree},
		{name: "the memory of the process", how: loadModuleMemory, file: plain, memory: true, taints: domain.TaintOutOfTree},
		{name: "a file in memory", how: loadModuleMemfd, file: plain, fromFile: true, nameless: true, anon: true, taints: domain.TaintOutOfTree},
		{name: "a file that was removed", how: loadModuleRemoved, file: plain, fromFile: true, nameless: true, taints: domain.TaintOutOfTree},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pid := mustRun(t, loading(t, "", tt.how, tt.file))
			m := r.moduleOf(pid)
			if m.Name != testModule {
				t.Errorf("Name = %q, want %q", m.Name, testModule)
			}
			if m.Release != release(t) {
				t.Errorf("Release = %q, want %q", m.Release, release(t))
			}
			if m.FromFile != tt.fromFile || m.FromMemory != tt.memory {
				t.Errorf("FromFile, FromMemory = %v, %v; want %v, %v", m.FromFile, m.FromMemory, tt.fromFile, tt.memory)
			}
			if m.Nameless != tt.nameless || m.Anonymous != tt.anon {
				t.Errorf("Nameless, Anonymous = %v, %v; want %v, %v", m.Nameless, m.Anonymous, tt.nameless, tt.anon)
			}
			if m.Kept != tt.kept {
				t.Errorf("Kept = %v, want %v (path %q)", m.Kept, tt.kept, m.Path)
			}
			if m.Taints&(domain.TaintOutOfTree|domain.TaintUnsigned|domain.TaintForced) != tt.taints {
				t.Errorf("Taints = %#x, want %#x of the ones that are read", m.Taints, tt.taints)
			}
			// These kernels are built without the check of signatures.
			if m.Signed {
				t.Error("Signed is set for a module that nobody signed")
			}
			if m.Key.PID != pidOf(pid) || m.EUID != 0 {
				t.Errorf("the process is pid %d euid %d, want pid %d of root", m.Key.PID, m.EUID, pid)
			}
			if !tt.fromFile {
				if !m.File.IsZero() || m.Path != "" || m.Mode != 0 {
					t.Errorf("a module with no file has file %v, path %q and mode %o", m.File, m.Path, m.Mode)
				}
				return
			}
			if m.Owner != tt.owner {
				t.Errorf("Owner = %d, want %d", m.Owner, tt.owner)
			}
			if loose := m.DirMode&domain.ModeWorldWritable != 0 || m.DirOwner != 0; loose != tt.loose {
				t.Errorf("the directory is of user %d with mode %o, want one that others can write: %v", m.DirOwner, m.DirMode, tt.loose)
			}
			if tt.nameless {
				return
			}
			checkFile(t, "module", m.File, tt.file)
			if m.PathTruncated || m.Path != tt.file {
				t.Errorf("Path = %q (truncated %v), want %q", m.Path, m.PathTruncated, tt.file)
			}
		})
	}
}

func TestAModuleThatTheKernelRefusesIsNotReported(t *testing.T) {
	requireModules(t)
	file := filepath.Join(t.TempDir(), testModule+".ko")
	if err := os.WriteFile(file, []byte("this is not a module"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := built(t, rootDir(t), false)

	r := record(t, Options{})
	for _, how := range []string{loadModuleFile, loadModuleMemory} {
		cmd := loading(t, "", how, file)
		cmd.Stderr = nil
		if err := cmd.Run(); err == nil {
			t.Fatalf("%s: the kernel took a file that is not a module", how)
		}
		r.exit(cmd.Process.Pid)
	}
	// And the next one that it takes is reported with its own file, not with
	// what the attempts before left.
	pid := mustRun(t, loading(t, "", loadModuleMemory, good))
	if m := r.moduleOf(pid); m.FromFile || !m.FromMemory {
		t.Errorf("a module from memory is reported with FromFile %v and FromMemory %v", m.FromFile, m.FromMemory)
	}
	for _, ev := range r.seen {
		if ev.Kind == domain.KindModule && ev.Module.Key.PID != pidOf(pid) {
			t.Errorf("a module is reported for pid %d, whose load the kernel refused", ev.Module.Key.PID)
		}
	}
}

func TestTheSameModuleLoadedAgainIsReportedAgain(t *testing.T) {
	requireModules(t)
	file := built(t, rootDir(t), false)
	r := record(t, Options{})
	// One process loads and unloads it three times: the kernel may well put
	// it in the same place every time.
	script := fmt.Sprintf("for i in 1 2 3; do insmod %s && rmmod %s || exit 1; done", file, testModule)
	if _, err := exec.LookPath("insmod"); err != nil {
		t.Skip("insmod is not installed")
	}
	cmd := exec.Command("sh", "-c", script)
	cmd.Stderr = os.Stderr
	pid := mustRun(t, cmd)
	r.exit(pid)
	loads := 0
	for _, ev := range r.seen {
		if ev.Kind == domain.KindModule && ev.Module.Name == testModule {
			loads++
		}
	}
	if loads != 3 {
		t.Errorf("%d loads of the module were reported, want 3", loads)
	}
	if lost, err := r.src.Lost(); err != nil || lost[domain.KindModule] != 0 {
		t.Errorf("lost = %v (%v), want no module counted as lost", lost, err)
	}
}

func TestABPFProgramIsReportedOnceTheKernelTakesIt(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})
	for _, tt := range []struct {
		how      string
		kind     uint32
		attachTo string
		none     bool
	}{
		{how: bpfKprobe, kind: domain.BPFKprobe},
		{how: bpfTracepoint, kind: domain.BPFTracepoint},
		{how: bpfRawTP, kind: domain.BPFRawTracepoint},
		{how: bpfFentry, kind: domain.BPFTracing, attachTo: "commit_creds"},
		{how: bpfLSM, kind: domain.BPFLSM, attachTo: "bpf_lsm_file_open"},
		{how: bpfXDP, kind: domain.BPFXDP},
		{how: bpfSchedCls, kind: domain.BPFSchedCls},
		{how: bpfSocket, kind: domain.BPFSocketFilter},
		{how: bpfCgroupSKB, kind: domain.BPFCgroupSKB},
		{how: bpfCgroupDevice, kind: domain.BPFCgroupDevice},
		// A program is one, however many functions it has.
		{how: bpfFunctions, kind: domain.BPFKprobe},
		{how: bpfRefused, none: true},
		{how: bpfClassic, none: true},
	} {
		t.Run(tt.how, func(t *testing.T) {
			pid := mustRun(t, loading(t, "", tt.how, ""))
			found := r.programsOf(pid)
			if tt.none {
				if len(found) != 0 {
					t.Fatalf("%d program(s) reported, want none: %+v", len(found), found[0])
				}
				return
			}
			if len(found) != 1 {
				t.Fatalf("%d program(s) reported, want 1", len(found))
			}
			p := found[0]
			if p.Type != tt.kind {
				t.Errorf("Type = %d (%s), want %d", p.Type, domain.BPFTypeName(p.Type), tt.kind)
			}
			if p.ID == 0 || p.Insns == 0 {
				t.Errorf("ID = %d and Insns = %d, want both set", p.ID, p.Insns)
			}
			if p.AttachTo != tt.attachTo {
				t.Errorf("AttachTo = %q, want %q", p.AttachTo, tt.attachTo)
			}
			if p.EUID != 0 || p.Exe.IsZero() {
				t.Errorf("the process has euid %d and image %v, want root and the test binary", p.EUID, p.Exe)
			}
		})
	}
}

func TestAskingForAProgramThatIsThereIsNotALoad(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})
	prog, err := ebpf.NewProgram(labSpec(bpfKprobe))
	if err != nil {
		t.Fatalf("load a program: %v", err)
	}
	defer prog.Close() //nolint:errcheck // nothing to do about it
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, ok := info.ID()
	if !ok {
		t.Skip("this kernel does not say the number of a program")
	}
	pid := mustRun(t, loading(t, "", bpfAsked, strconv.FormatUint(uint64(id), 10)))
	r.exit(pid)
	for _, ev := range r.seen {
		if ev.Kind == domain.KindBPF && ev.BPF.Key.PID == pidOf(pid) {
			t.Errorf("a program is reported for a process that loaded none: %+v", ev.BPF)
		}
	}
}

func TestTheProgramsOfTheSensorItselfAreNotReported(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})

	// A second sensor in this same process, which loads every program again,
	// and one that refuses, where the kernel can.
	second, err := Open(Options{})
	if err != nil {
		t.Fatalf("Open a second source: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if canBlock("/sys") == nil {
		third, err := Open(refusing())
		if err != nil {
			t.Fatalf("Open a source that refuses: %v", err)
		}
		if err := third.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
	// And a program that this process loads by hand.
	prog, err := ebpf.NewProgram(labSpec(bpfKprobe))
	if err != nil {
		t.Fatalf("load a program: %v", err)
	}
	_ = prog.Close()

	// Another process is reported: it marks the end of what to look at.
	pid := mustRun(t, loading(t, "", bpfKprobe, ""))
	if found := r.programsOf(pid); len(found) != 1 {
		t.Fatalf("%d program(s) of another process reported, want 1", len(found))
	}
	self := pidOf(os.Getpid())
	for _, ev := range r.seen {
		if ev.Kind == domain.KindBPF && ev.BPF.Key.PID == self {
			t.Errorf("a program of the sensor itself is reported: %q, type %s", ev.BPF.Name, domain.BPFTypeName(ev.BPF.Type))
		}
	}
}

// loadsOf returns the alerts about a process by the two rules of kernel code.
func loadsOf(w *watcher, pid int) []detect.Alert {
	var found []detect.Alert
	for _, a := range w.about(pid) {
		if a.Rule == detect.ForeignModule || a.Rule == detect.KernelProgram {
			found = append(found, a)
		}
	}
	return found
}

// severityOf returns the severity of the only alert of a list, or nothing when
// the list is empty. More than one fails the test.
func severityOf(t *testing.T, alerts []detect.Alert) string {
	t.Helper()
	switch len(alerts) {
	case 0:
		return "none"
	case 1:
		return alerts[0].Severity.String()
	default:
		t.Fatalf("%d alerts, want one at most: %+v", len(alerts), alerts)
		return ""
	}
}

func TestAForeignModuleRaisesAnAlertByWhereItCameFrom(t *testing.T) {
	requireModules(t)
	temp := built(t, t.TempDir(), false)
	plain := built(t, rootDir(t), false)
	kept := built(t, keptDir(t, rootDir(t)), false)
	inTree := built(t, keptDir(t, rootDir(t)), true)
	inTreeElsewhere := built(t, rootDir(t), true)
	self := launcher(t)

	w := watch(t)
	for _, tt := range []struct {
		name, how, file, want string
	}{
		{"a module of the kernel, kept with the others", loadModuleFile, inTree, "none"},
		{"an out-of-tree module, kept with the others", loadModuleFile, kept, "low"},
		{"a module in a directory of root that is not that of the modules", loadModuleFile, plain, "high"},
		{"one that says it is of the kernel, in the same place", loadModuleFile, inTreeElsewhere, "high"},
		{"a module in the directory of temporary files", loadModuleFile, temp, "high"},
		{"a module in a file in memory", loadModuleMemfd, kept, "high"},
		{"a module in a file that was removed", loadModuleRemoved, kept, "high"},
		{"an out-of-tree module from the memory of the process", loadModuleMemory, kept, "medium"},
		{"one that says it is of the kernel, from memory", loadModuleMemory, inTree, "low"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pid := mustRun(t, loading(t, self, tt.how, tt.file))
			w.untilExit(pid)
			alerts := loadsOf(w, pid)
			if got := severityOf(t, alerts); got != tt.want {
				t.Fatalf("severity %s, want %s: %+v", got, tt.want, alerts)
			}
			if len(alerts) == 0 {
				return
			}
			a := alerts[0]
			if a.Rule != detect.ForeignModule || a.Module == nil || a.Module.Name != testModule {
				t.Errorf("rule %s about module %+v, want %s about %s", a.Rule, a.Module, detect.ForeignModule, testModule)
			}
			if a.Trigger != domain.KindModule {
				t.Errorf("Trigger = %s, want %s", a.Trigger, domain.KindModule)
			}
		})
	}
}

func TestAKernelProgramRaisesAnAlertByWhatItCanSee(t *testing.T) {
	requireKernel(t)
	self := launcher(t)
	// A copy that belongs to somebody else, and that root runs all the same.
	theirs := filepath.Join(filepath.Dir(self), "theirs")
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(theirs, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(theirs, nobodyUID, nobodyUID); err != nil {
		t.Fatal(err)
	}

	w := watch(t)
	for _, tt := range []struct {
		how, self, want string
	}{
		{bpfSocket, self, "none"},
		{bpfCgroupSKB, self, "none"},
		{bpfCgroupDevice, self, "none"},
		{bpfClassic, self, "none"},
		{bpfRefused, self, "none"},
		{bpfKprobe, self, "medium"},
		{bpfTracepoint, self, "medium"},
		{bpfRawTP, self, "medium"},
		{bpfFentry, self, "medium"},
		{bpfLSM, self, "medium"},
		{bpfXDP, self, "medium"},
		{bpfSchedCls, self, "medium"},
		{bpfKprobe, theirs, "high"},
		{bpfSocket, theirs, "none"},
	} {
		t.Run(tt.how+" by "+filepath.Base(tt.self), func(t *testing.T) {
			pid := mustRun(t, loading(t, tt.self, tt.how, ""))
			w.untilExit(pid)
			alerts := loadsOf(w, pid)
			if got := severityOf(t, alerts); got != tt.want {
				t.Fatalf("severity %s, want %s: %+v", got, tt.want, alerts)
			}
			if len(alerts) == 0 {
				return
			}
			a := alerts[0]
			if a.Rule != detect.KernelProgram || a.BPF == nil || a.Trigger != domain.KindBPF {
				t.Errorf("rule %s, program %+v, trigger %s; want %s about a program", a.Rule, a.BPF, a.Trigger, detect.KernelProgram)
			}
		})
	}
}

func TestASocketFilterOfAnOrdinaryUserRaisesNothing(t *testing.T) {
	requireKernel(t)
	const setting = "/proc/sys/kernel/unprivileged_bpf_disabled"
	before, err := os.ReadFile(setting)
	if err != nil {
		t.Skipf("this kernel has no such setting: %v", err)
	}
	switch strings.TrimSpace(string(before)) {
	case "0":
	case "2":
		// The kernel lets it be opened again from this value, and not from 1.
		if err := os.WriteFile(setting, []byte("0"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.WriteFile(setting, before, 0); err != nil {
				t.Errorf("put %s back: %v", setting, err)
			}
		})
	default:
		t.Skipf("%s is %s: ordinary users cannot load programs, and that cannot be undone", setting, before)
	}

	self := launcher(t)
	w := watch(t)
	pid := mustRun(t, asNobody(loading(t, self, bpfSocket, "")))
	var loaded *domain.BPFProgram
	w.until("exit of the process", func(ev domain.Event) bool {
		if ev.Kind == domain.KindBPF && ev.BPF.Key.PID == pidOf(pid) && ev.BPF.Name == labProgram {
			loaded = ev.BPF
		}
		return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pidOf(pid)
	})
	if loaded == nil || loaded.Type != domain.BPFSocketFilter || loaded.EUID != nobodyUID {
		t.Fatalf("the program reported is %+v, want a socket filter of user %d", loaded, nobodyUID)
	}
	if alerts := loadsOf(w, pid); len(alerts) != 0 {
		t.Errorf("%d alert(s) about the socket filter of an ordinary user: %+v", len(alerts), alerts)
	}
}

func TestAnExceptionForTheLoaderSilencesKernelCode(t *testing.T) {
	requireModules(t)
	self, shell := launcher(t), program(t, "sh")
	file := built(t, keptDir(t, rootDir(t)), false)
	rule := func(id, rule string) string {
		return strings.Replace(expected(id, self, shell), "rule: R1", "rule: "+rule, 1)
	}
	except := exceptions(t, rule("module", "K1")+rule("program", "K2"))
	w := watchWith(t, Options{}, except)
	for _, how := range []string{loadModuleFile, bpfKprobe} {
		// Below a shell, and then with no shell above it.
		cmd := exec.Command(shell, "-c", `"$0"; exit $?`, self)
		cmd.Env = append(os.Environ(), loadEnv+"="+how, loadFileEnv+"="+file)
		cmd.Stderr = os.Stderr
		below := mustRun(t, cmd)
		w.untilExit(below)
		direct := mustRun(t, loading(t, self, how, file))
		w.untilExit(direct)
		for _, a := range w.alerts {
			if a.Rule != detect.ForeignModule && a.Rule != detect.KernelProgram {
				continue
			}
			if len(a.Lineage) > 1 && a.Lineage[1].Key.PID == pidOf(below) {
				t.Errorf("%s: an alert about a loader that an exception names, where it names it: %+v", how, a)
			}
		}
		if alerts := loadsOf(w, direct); len(alerts) != 1 {
			t.Errorf("%s: %d alert(s) about the same loader in another place, want 1", how, len(alerts))
		}
	}
	for _, hit := range except.Hits() {
		if hit.Count != 1 {
			t.Errorf("the exception %s applied %d time(s), want 1", hit.ID, hit.Count)
		}
	}
}

func TestASensorThatRefusesLetsKernelCodeIn(t *testing.T) {
	requireBlock(t)
	requireModules(t)
	file := built(t, t.TempDir(), false)
	self := launcher(t)
	w := watchWith(t, refusing(), nil)
	for _, tt := range []struct{ how, want string }{
		{loadModuleFile, "high"},
		{loadModuleMemory, "medium"},
		{bpfKprobe, "medium"},
	} {
		// run fails the test if the copy could not load what it was told to.
		pid := mustRun(t, loading(t, self, tt.how, file))
		w.untilExit(pid)
		if got := severityOf(t, loadsOf(w, pid)); got != tt.want {
			t.Errorf("%s: severity %s, want %s", tt.how, got, tt.want)
		}
	}
	if len(w.refused) != 0 {
		t.Errorf("%d execution(s) refused, want none: these rules only report", len(w.refused))
	}
}
