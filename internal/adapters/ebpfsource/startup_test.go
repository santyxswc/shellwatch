//go:build linux && (amd64 || arm64)

/*
 * @file startup_test.go
 * @brief Tests of the description of what already existed at start, over made-up /proc files and directory
 *        trees. None of them needs a kernel.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// statLine returns the contents of a /proc/<pid>/stat file with the given name
// and start time. Every other numeric field holds its own field number, so a
// parser that counts wrong reads a telling value.
func statLine(comm, start string) string {
	fields := []string{"S"}
	for n := 4; n <= 30; n++ {
		if n == 22 {
			fields = append(fields, start)
			continue
		}
		fields = append(fields, strconv.Itoa(n))
	}
	return "321 (" + comm + ") " + strings.Join(fields, " ") + "\n"
}

func TestStartTicks(t *testing.T) {
	tests := []struct {
		name string
		stat string
		want uint64
		ok   bool
	}{
		{name: "plain name", stat: statLine("sh", "25623"), want: 25623, ok: true},
		{name: "name with spaces and parentheses", stat: statLine("a) S 1 (b c)", "777"), want: 777, ok: true},
		{name: "name with a newline", stat: statLine("a\nb", "5"), want: 5, ok: true},
		{name: "empty input"},
		{name: "no parenthesis", stat: "321 sh S 1 2 3"},
		{name: "nothing after the name", stat: "321 (sh)"},
		{name: "one field too few", stat: "321 (sh) S" + strings.Repeat(" 1", 18)},
		{name: "not a number", stat: statLine("sh", "soon")},
		{name: "negative number", stat: statLine("sh", "-1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := startTicks(tt.stat)
			if ok != tt.ok || (ok && got != tt.want) {
				t.Errorf("startTicks(%q) = %d, %t, want %d, %t", tt.stat, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestFindCgroupRoot(t *testing.T) {
	const (
		rootfs = "25 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
		sysfs  = "36 25 0:31 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n"
		v2     = "42 36 0:36 / /sys/fs/cgroup rw,nosuid,nodev shared:9 - cgroup2 cgroup2 rw,nsdelegate\n"
		v1     = "43 36 0:37 / /sys/fs/cgroup/memory rw shared:10 - cgroup cgroup rw,memory\n" +
			"44 36 0:38 / /sys/fs/cgroup/pids rw shared:11 - cgroup cgroup rw,pids\n"
		subtree = "45 36 0:36 /system.slice /mnt/slice rw shared:9 - cgroup2 cgroup2 rw\n"
		// What a container sees: its own groups as if they were the hierarchy,
		// and the one of the machine where it was given to it.
		own   = "610 600 0:36 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n"
		given = "620 600 0:36 /../../../.. /host/cgroup ro,relatime - cgroup2 cgroup2 rw\n"
		over  = "621 600 0:36 /../../../.. /sys/fs/cgroup ro,relatime - cgroup2 cgroup2 rw\n"
	)
	tests := []struct {
		name      string
		mountinfo string
		// whole are the directories that are the first one of the hierarchy.
		whole []string
		want  string
	}{
		{name: "in a container, the hierarchy of the machine given elsewhere", mountinfo: own + given, whole: []string{"/host/cgroup"}, want: "/host/cgroup"},
		{name: "in a container, given in the place of its own", mountinfo: over, whole: []string{"/sys/fs/cgroup"}, want: "/sys/fs/cgroup"},
		{name: "in a container, given over its own", mountinfo: own + over, whole: []string{"/sys/fs/cgroup"}, want: "/sys/fs/cgroup"},
		{name: "in a container, with its own groups alone", mountinfo: own, want: "/sys/fs/cgroup"},
		{name: "a way up that does not reach the first group", mountinfo: given},
		{name: "on a machine", mountinfo: rootfs + sysfs + v2, whole: []string{"/sys/fs/cgroup"}, want: "/sys/fs/cgroup"},
		{name: "unified hierarchy", mountinfo: rootfs + sysfs + v2, want: "/sys/fs/cgroup"},
		{name: "only version 1", mountinfo: rootfs + sysfs + v1},
		{name: "only part of the hierarchy", mountinfo: rootfs + subtree},
		{name: "part of the hierarchy listed first", mountinfo: subtree + v2, want: "/sys/fs/cgroup"},
		{
			name:      "no optional fields",
			mountinfo: "42 36 0:36 / /cg rw - cgroup2 none rw\n",
			want:      "/cg",
		},
		{
			name:      "escaped path",
			mountinfo: `42 36 0:36 / /mnt/my\040cgroups rw shared:9 - cgroup2 cgroup2 rw` + "\n",
			want:      "/mnt/my cgroups",
		},
		{name: "no separator", mountinfo: "42 36 0:36 / /sys/fs/cgroup rw cgroup2 cgroup2 rw\n\ngarbage\n"},
		{name: "broken line before a good one", mountinfo: "garbage\n" + v2, want: "/sys/fs/cgroup"},
		{name: "too few fields", mountinfo: "42 36 0:36 / - cgroup2 cgroup2 rw\n"},
		{name: "empty input"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			whole := func(path string) bool { return slices.Contains(tt.whole, path) }
			if got := findCgroupRoot(strings.NewReader(tt.mountinfo), whole); got != tt.want {
				t.Errorf("findCgroupRoot = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestIsCgroupRootTellsTheFirstGroupFromTheRest looks at the hierarchy of the
// machine that runs the test, and reads nothing but two inode numbers.
func TestIsCgroupRootTellsTheFirstGroupFromTheRest(t *testing.T) {
	if isCgroupRoot(t.TempDir()) {
		t.Error("a directory of a file system is not the first control group")
	}
	const root = "/sys/fs/cgroup"
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skipf("%s is not the unified hierarchy here", root)
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skip(err)
	}
	// 0::/user.slice/session.scope
	_, own, found := strings.Cut(strings.TrimSpace(string(data)), "::")
	if !found || strings.Contains(own, "\n") {
		t.Skipf("the group of this process is not told in one line: %q", data)
	}
	if own == "/" {
		// As a process of a container sees itself: the mount is the one of its
		// own groups, and its first directory is not the first of the machine.
		t.Skip("this process sees its own group as the first one")
	}
	if !isCgroupRoot(root) {
		t.Errorf("%s is the first control group, and isCgroupRoot says no", root)
	}
	if isCgroupRoot(filepath.Join(root, own)) {
		t.Errorf("%s is not the first control group, and isCgroupRoot says yes", filepath.Join(root, own))
	}
}

func TestUnescapeMount(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "nothing to undo", in: "/sys/fs/cgroup", want: "/sys/fs/cgroup"},
		{name: "space", in: `/a\040b`, want: "/a b"},
		{name: "tab, newline and backslash", in: `/\011\012\134`, want: "/\t\n\\"},
		{name: "escape at the end", in: `/a\040`, want: "/a "},
		{name: "consecutive escapes", in: `\040\040`, want: "  "},
		{name: "unfinished escape", in: `/a\04`, want: `/a\04`},
		{name: "lone backslash", in: `/a\`, want: `/a\`},
		{name: "not octal", in: `/a\xyz`, want: `/a\xyz`},
		{name: "larger than a byte", in: `/a\777`, want: `/a\777`},
		{name: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unescapeMount(tt.in); got != tt.want {
				t.Errorf("unescapeMount(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestExePath(t *testing.T) {
	const (
		ticks  = 25623
		target = "/usr/bin/demo"
	)
	// A start time between two ticks: /proc only keeps whole ticks.
	key := domain.ProcKey{PID: 321, StartNs: ticks*nsPerTick + nsPerTick - 1}
	matching := statLine("demo", strconv.Itoa(ticks))

	tests := []struct {
		name string
		link string
		stat string
		want string
	}{
		{name: "same process", link: target, stat: matching, want: target},
		{name: "pid reused", link: target, stat: statLine("demo", strconv.Itoa(ticks+1))},
		{name: "unreadable start time", link: target, stat: "nonsense"},
		{name: "no exe link", stat: matching},
		{name: "no stat file", link: target},
		{name: "no process"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proc := t.TempDir()
			dir := filepath.Join(proc, "321")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if tt.link != "" {
				if err := os.Symlink(tt.link, filepath.Join(dir, "exe")); err != nil {
					t.Fatal(err)
				}
			}
			if tt.stat != "" {
				if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(tt.stat), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := exePath(proc, key); got != tt.want {
				t.Errorf("exePath = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCmdline(t *testing.T) {
	const ticks = 25623
	key := domain.ProcKey{PID: 321, StartNs: ticks * nsPerTick}
	matching := statLine("demo", strconv.Itoa(ticks))
	long := strings.Repeat("a", maxCmdline-3)

	tests := []struct {
		name      string
		cmdline   *string
		stat      string
		want      []string
		truncated bool
	}{
		{name: "arguments", cmdline: new("sh\x00-c\x00echo hi\x00"), stat: matching, want: []string{"sh", "-c", "echo hi"}},
		{name: "empty argument", cmdline: new("a\x00\x00b\x00"), stat: matching, want: []string{"a", "", "b"}},
		{name: "rewritten without a terminator", cmdline: new("sshd: user@pts/0"), stat: matching, want: []string{"sshd: user@pts/0"}},
		{name: "exactly what is kept", cmdline: new("sh\x00" + long), stat: matching, want: []string{"sh", long}},
		{name: "longer than what is kept", cmdline: new("sh\x00" + long + "bc\x00d\x00"), stat: matching, want: []string{"sh", long}, truncated: true},
		{name: "kernel thread", cmdline: new(""), stat: matching},
		{name: "pid reused", cmdline: new("sh\x00"), stat: statLine("demo", strconv.Itoa(ticks+1))},
		{name: "no stat file", cmdline: new("sh\x00")},
		{name: "no process"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proc := t.TempDir()
			dir := filepath.Join(proc, "321")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if tt.cmdline != nil {
				if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(*tt.cmdline), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tt.stat != "" {
				if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(tt.stat), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, truncated := cmdline(proc, key)
			if !slices.Equal(got, tt.want) || truncated != tt.truncated {
				t.Errorf("cmdline = %q, truncated %t; want %q, truncated %t", got, truncated, tt.want, tt.truncated)
			}
		})
	}
}

// inode returns the inode number of a file.
func inode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("no inode for %s", path)
	}
	return st.Ino
}

func TestSnapshotCgroups(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"cgroup.procs", filepath.Join("a", "cgroup.stat")} {
		if err := os.WriteFile(filepath.Join(root, file), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A link to a directory is not a group, and is not followed.
	if err := os.Symlink(filepath.Join(root, "a"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}

	before, err := bootNow()
	if err != nil {
		t.Fatal(err)
	}
	s := &Source{clock: testClock}
	events, err := s.walkCgroups(root)
	if err != nil {
		t.Fatalf("walkCgroups: %v", err)
	}

	paths := []string{"/", "/a", "/a/b"}
	if len(events) != len(paths) {
		t.Fatalf("got %d events, want %d", len(events), len(paths))
	}
	for i, path := range paths {
		ev := events[i]
		if ev.Kind != domain.KindCgroup || ev.Cgroup == nil {
			t.Fatalf("event %d = %+v, want a cgroup", i, ev)
		}
		want := domain.Cgroup{ID: inode(t, filepath.Join(root, path)), Path: path, Existing: true}
		if *ev.Cgroup != want {
			t.Errorf("event %d = %+v, want %+v", i, *ev.Cgroup, want)
		}
		if ev.BootNs < before || !ev.Time.Equal(testClock.wall(ev.BootNs)) {
			t.Errorf("event %d is stamped %d, %v", i, ev.BootNs, ev.Time)
		}
	}
}

func TestSnapshotCgroupsOfAMissingRoot(t *testing.T) {
	events, err := (&Source{}).snapshotCgroups(filepath.Join(t.TempDir(), "missing"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("events = %v, error = %v, want fs.ErrNotExist", events, err)
	}
}

func TestSnapshotCgroupsRefusesADirectoryThatIsNotTheHierarchy(t *testing.T) {
	// The inode numbers of ordinary directories would be taken for group ids.
	root := t.TempDir()
	events, err := (&Source{}).snapshotCgroups(root)
	if err == nil || !strings.Contains(err.Error(), "is not a mount of the unified control group hierarchy") {
		t.Errorf("events = %v, error = %v, want a refusal", events, err)
	}
}

func TestFindCgroupRootReadsPastAVeryLongLine(t *testing.T) {
	long := "40 1 0:50 / /mnt/overlay rw - overlay overlay rw,lowerdir=" + strings.Repeat("l", 200<<10) + "\n"
	mountinfo := long + "36 25 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
	if got := findCgroupRoot(strings.NewReader(mountinfo), func(string) bool { return false }); got != "/sys/fs/cgroup" {
		t.Errorf("findCgroupRoot = %q, want the mount after the long line", got)
	}
}
