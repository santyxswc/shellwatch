/*
 * @file hostinfo_test.go
 * @brief Tests of the collector over an in-memory file system and fake probes.
 * @author Santiago Caicedo
 */

package hostinfo

import (
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/santyxswc/shellwatch/internal/app"
)

// fakeTypes answers a lookup with the error stored for the name.
type fakeTypes map[string]error

func (f fakeTypes) TypeByName(name string, _ any) error { return f[name] }

// deniedFS refuses every access.
type deniedFS struct{}

func (deniedFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
}

func file(data string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(data)} }

// collector returns a collector over fsys where every probe succeeds.
func collector(fsys fs.FS) Collector {
	return Collector{
		FS:              fsys,
		Uname:           func() (string, string, error) { return "x86_64", "6.12.1", nil },
		LoadBTF:         func() (TypeFinder, error) { return fakeTypes{}, nil },
		HaveMapType:     func(ebpf.MapType) error { return nil },
		HaveProgramType: func(ebpf.ProgramType) error { return nil },
	}
}

func collect(t *testing.T, c Collector) app.HostFacts {
	t.Helper()
	facts, err := c.Collect()
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

func TestCollect(t *testing.T) {
	got := collect(t, collector(fstest.MapFS{
		btfPath:          file("btf"),
		statusPath:       file("Name:\tshellwatch\nCapEff:\t000001ffffffffff\nCapBnd:\t0\n"),
		lockdownPath:     file("none [integrity] confidentiality\n"),
		lsmPath:          file("capability,lockdown,bpf"),
		unprivilegedPath: file("2\n"),
		mountinfoPath: file("22 1 0:21 / /proc rw - proc proc rw\n" +
			"36 25 0:31 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,nsdelegate\n"),
	}))

	disabled := 2
	hooks := make(map[string]app.Presence)
	for _, h := range app.Hooks() {
		hooks[h.Name] = app.Present
	}
	want := app.HostFacts{
		Machine:                 "x86_64",
		KernelRelease:           "6.12.1",
		BTF:                     app.Present,
		CapEff:                  0x1ffffffffff,
		CapEffKnown:             true,
		Lockdown:                app.LockdownIntegrity,
		UnprivilegedBPFDisabled: &disabled,
		LSMs:                    []string{"capability", "lockdown", "bpf"},
		CgroupV2:                app.Present,
		Hooks:                   hooks,
		RingBuf:                 app.ProbeSupported,
		Tracing:                 app.ProbeSupported,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("facts = %+v\nwant    %+v", got, want)
	}
}

func TestCollectCgroupV2(t *testing.T) {
	tests := []struct {
		name      string
		mountinfo string
		want      app.Presence
	}{
		{"only the old hierarchies", "30 25 0:26 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n", app.Absent},
		{"no mounts", "", app.Absent},
		{"a path that imitates the type", `40 1 8:1 / /mnt/a\040-\040cgroup2\040x rw - ext4 /dev/sda1 rw` + "\n", app.Absent},
		{"mounted somewhere else", "50 1 0:40 / /run/cg rw - cgroup2 none rw\n", app.Present},
		{"cut short before it could be found", strings.Repeat("22 1 0:21 / /proc rw - proc proc rw\n", maxFileSize/36+1), app.PresenceUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := collect(t, collector(fstest.MapFS{mountinfoPath: file(tt.mountinfo)})).CgroupV2
			if got != tt.want {
				t.Errorf("CgroupV2 = %v, want %v", got, tt.want)
			}
		})
	}
	if got := collect(t, collector(fstest.MapFS{})).CgroupV2; got != app.PresenceUnknown {
		t.Errorf("CgroupV2 = %v without a mountinfo file, want unknown", got)
	}
}

func TestCollectMissingAndDeniedFiles(t *testing.T) {
	missing := collect(t, collector(fstest.MapFS{}))
	if missing.BTF != app.Absent || missing.Lockdown != app.LockdownAbsent {
		t.Errorf("facts = %+v", missing)
	}
	denied := collect(t, collector(deniedFS{}))
	if denied.BTF != app.PresenceUnknown || denied.Lockdown != app.LockdownUnknown {
		t.Errorf("facts = %+v", denied)
	}
	for _, f := range []app.HostFacts{missing, denied} {
		if f.CapEffKnown || f.LSMs != nil || f.UnprivilegedBPFDisabled != nil {
			t.Errorf("facts = %+v", f)
		}
	}
}

func TestCollectMalformedFiles(t *testing.T) {
	tests := []struct {
		name  string
		files fstest.MapFS
	}{
		{"empty", fstest.MapFS{statusPath: file(""), lockdownPath: file(""), lsmPath: file(""), unprivilegedPath: file("")}},
		{"hostile", fstest.MapFS{
			statusPath:       file("CapEff:\t\x1b[2J\n"),
			lockdownPath:     file("[\x1b[2J]"),
			lsmPath:          file("bpf,\x1b[2J"),
			unprivilegedPath: file("\x1b"),
		}},
		{"unclosed", fstest.MapFS{statusPath: file("Name: x\n"), lockdownPath: file("[none"), lsmPath: file("a,,b")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := collect(t, collector(tt.files))
			if f.CapEffKnown || f.Lockdown != app.LockdownUnknown || f.LSMs != nil || f.UnprivilegedBPFDisabled != nil {
				t.Errorf("facts = %+v", f)
			}
		})
	}
}

func TestLockdownModes(t *testing.T) {
	for text, want := range map[string]app.LockdownMode{
		"[none] integrity confidentiality": app.LockdownNone,
		"none integrity [confidentiality]": app.LockdownConfidentiality,
	} {
		if got := collect(t, collector(fstest.MapFS{lockdownPath: file(text)})).Lockdown; got != want {
			t.Errorf("%q: mode = %d, want %d", text, got, want)
		}
	}
}

func TestCollectHooks(t *testing.T) {
	c := collector(fstest.MapFS{})
	c.LoadBTF = func() (TypeFinder, error) {
		return fakeTypes{
			"commit_creds":       fmt.Errorf("type: %w", btf.ErrNotFound),
			"security_mmap_file": errors.New("broken"),
			"bpf_iter_task":      fmt.Errorf("type: %w", btf.ErrMultipleMatches),
		}, nil
	}
	hooks := collect(t, c).Hooks
	for name, want := range map[string]app.Presence{
		"commit_creds":       app.Absent,
		"security_mmap_file": app.PresenceUnknown,
		"bpf_iter_task":      app.Present,
	} {
		if hooks[name] != want {
			t.Errorf("%s = %d, want %d", name, hooks[name], want)
		}
	}

	c.LoadBTF = func() (TypeFinder, error) { return nil, errors.New("no btf") }
	if hooks := collect(t, c).Hooks; hooks != nil {
		t.Errorf("hooks = %v, want none", hooks)
	}
}

func TestProbeResult(t *testing.T) {
	tests := []struct {
		err  error
		want app.ProbeResult
	}{
		{nil, app.ProbeSupported},
		{fmt.Errorf("probe: %w", ebpf.ErrNotSupported), app.ProbeUnsupported},
		{fmt.Errorf("probe: %w", syscall.EPERM), app.ProbeNeedsPrivileges},
		{syscall.EACCES, app.ProbeNeedsPrivileges},
		{syscall.ENOMEM, app.ProbeFailed},
	}
	for _, tt := range tests {
		if got := probeResult(tt.err); got != tt.want {
			t.Errorf("probeResult(%v) = %d, want %d", tt.err, got, tt.want)
		}
	}
}

func TestUnameFails(t *testing.T) {
	broken := errors.New("no uname")
	c := collector(fstest.MapFS{})
	c.Uname = func() (string, string, error) { return "", "", broken }
	if _, err := c.Collect(); !errors.Is(err, broken) {
		t.Errorf("err = %v", err)
	}
}

// TestLive only checks what holds on any Linux machine, privileged or not.
func TestLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux")
	}
	f := collect(t, Live())
	if f.Machine == "" || f.KernelRelease == "" || !f.CapEffKnown {
		t.Errorf("facts = %+v", f)
	}
}

func TestLoadPrograms(t *testing.T) {
	long := strings.Repeat("x", 1000)
	tests := []struct {
		name   string
		err    error
		result app.ProbeResult
		said   string
	}{
		{"accepted", nil, app.ProbeSupported, ""},
		{"no privileges", fmt.Errorf("load: %w", syscall.EPERM), app.ProbeNeedsPrivileges, ""},
		{"not supported", fmt.Errorf("load: %w", ebpf.ErrNotSupported), app.ProbeUnsupported, "load: not supported"},
		{"refused", errors.New("load: invalid argument\nverifier log:\nR1 type=scalar"), app.ProbeFailed, "load: invalid argument"},
		{"endless answer", errors.New(long), app.ProbeFailed, long[:300]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := collector(fstest.MapFS{})
			c.LoadPrograms = func() error { return tt.err }
			facts := collect(t, c)
			if facts.Programs != tt.result || facts.ProgramsError != tt.said {
				t.Errorf("Programs = %v %q, want %v %q", facts.Programs, facts.ProgramsError, tt.result, tt.said)
			}
		})
	}

	// Whether the kernel can refuse an execution is asked the same way.
	for _, tt := range tests {
		t.Run("blocking "+tt.name, func(t *testing.T) {
			c := collector(fstest.MapFS{})
			c.CheckBlock = func() error { return tt.err }
			facts := collect(t, c)
			if facts.Block != tt.result || facts.BlockError != tt.said {
				t.Errorf("Block = %v %q, want %v %q", facts.Block, facts.BlockError, tt.result, tt.said)
			}
		})
	}
	if facts := collect(t, collector(fstest.MapFS{})); facts.Block != app.ProbeFailed || facts.BlockError != "" {
		t.Errorf("Block = %v %q when it is not asked", facts.Block, facts.BlockError)
	}

	// Without a loader the load is simply not tried.
	if facts := collect(t, collector(fstest.MapFS{})); facts.Programs != app.ProbeFailed || facts.ProgramsError != "" {
		t.Errorf("Programs = %v %q without a loader", facts.Programs, facts.ProgramsError)
	}
}
