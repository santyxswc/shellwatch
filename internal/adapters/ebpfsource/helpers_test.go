//go:build linux && (amd64 || arm64)

/*
 * @file helpers_test.go
 * @brief Tests of reading what the kernel is set up to start by itself, over made-up /proc and /sys trees.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// tree writes the files of a made-up machine, whose names start with proc/ or
// sys/, and returns where its /proc and /sys are.
func tree(t *testing.T, files map[string]string) (proc, sys string) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(root, "proc"), filepath.Join(root, "sys")
}

func TestEverySettingOfAProgramIsRead(t *testing.T) {
	proc, sys := tree(t, map[string]string{
		"proc/sys/kernel/modprobe":                   "/sbin/modprobe\n",
		"sys/kernel/uevent_helper":                   "/sbin/hotplug\n",
		"sys/module/nfs/parameters/cache_getent":     "/opt/getent\n",
		"sys/module/nfsd/parameters/cltrack_prog":    "/opt/cltrack\n",
		"sys/module/drbd/parameters/usermode_helper": "/opt/drbd\n",
		"proc/sys/fs/ocfs2/nm/hb_ctl_path":           "/opt/hb_ctl\n",
		"proc/sys/kernel/poweroff_cmd":               "/sbin/poweroff -f\n",
		"proc/sys/kernel/core_pattern":               "|/usr/lib/systemd/systemd-coredump %P %u\n",
		"sys/fs/cgroup/release_agent":                "/opt/agent\n",
		"sys/fs/cgroup/memory/release_agent":         "/opt/memory-agent\n",
		"sys/fs/cgroup/systemd/release_agent":        "/usr/lib/systemd/systemd-cgroups-agent\n",

		"sys/devices/system/machinecheck/machinecheck0/trigger": "/opt/mce\n",
		"sys/devices/system/machinecheck/machinecheck1/trigger": "/opt/mce-of-another\n",
	})
	want := []string{
		"/sbin/modprobe", "/sbin/hotplug", "/opt/getent", "/opt/cltrack", "/opt/drbd", "/opt/hb_ctl",
		"/sbin/poweroff", "/usr/lib/systemd/systemd-coredump",
		"/opt/agent", "/opt/memory-agent", "/usr/lib/systemd/systemd-cgroups-agent",
		"/opt/mce", "/opt/mce-of-another",
	}
	if got := configuredHelpers(proc, sys); !slices.Equal(got, want) {
		t.Errorf("configuredHelpers = %q\nwant %q", got, want)
	}
}

func TestSettingsThatNameNothing(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{name: "no files at all"},
		{name: "empty values", files: map[string]string{
			"proc/sys/kernel/modprobe": "\n", "sys/kernel/uevent_helper": "", "proc/sys/kernel/poweroff_cmd": " \n",
			"proc/sys/kernel/core_pattern": "\n", "sys/fs/cgroup/memory/release_agent": "\n",
		}},
		{name: "a core file by name", files: map[string]string{"proc/sys/kernel/core_pattern": "core.%p\n"}},
		{name: "a core file by path", files: map[string]string{"proc/sys/kernel/core_pattern": "/var/crash/core\n"}},
		{name: "a bar alone", files: map[string]string{"proc/sys/kernel/core_pattern": "|\n"}},
		{name: "a bar and spaces", files: map[string]string{"proc/sys/kernel/core_pattern": "|   \n"}},
		{
			name:  "no newline at the end",
			files: map[string]string{"proc/sys/kernel/modprobe": "/sbin/modprobe"},
			want:  []string{"/sbin/modprobe"},
		},
		{
			name:  "a path with spaces is kept whole",
			files: map[string]string{"proc/sys/kernel/modprobe": "/opt/my tools/modprobe\n"},
			want:  []string{"/opt/my tools/modprobe"},
		},
		{
			name: "the same path in several places",
			files: map[string]string{
				"proc/sys/kernel/modprobe": "/opt/x\n", "sys/kernel/uevent_helper": "/opt/x\n",
				"proc/sys/kernel/core_pattern":       "|/opt/x %p\n",
				"sys/fs/cgroup/memory/release_agent": "/opt/x\n",
			},
			want: []string{"/opt/x"},
		},
		{
			name:  "a setting longer than the limit",
			files: map[string]string{"proc/sys/kernel/modprobe": "/" + strings.Repeat("a", 2*maxHelper)},
			want:  []string{"/" + strings.Repeat("a", maxHelper-1)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proc, sys := tree(t, tt.files)
			if got := configuredHelpers(proc, sys); !slices.Equal(got, tt.want) {
				t.Errorf("configuredHelpers = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestASettingThatCannotBeReadIsEmpty(t *testing.T) {
	// A directory opens and cannot be read.
	if got := setting(t.TempDir()); got != "" {
		t.Errorf("setting = %q, want none", got)
	}
}

func TestTheProgramOfACommandIsItsFirstWord(t *testing.T) {
	for command, want := range map[string]string{
		"": "", "  ": "", "/bin/x": "/bin/x", " /bin/x  -a b": "/bin/x", "/bin/x\t-a": "/bin/x",
	} {
		if got := firstWord(command); got != want {
			t.Errorf("firstWord(%q) = %q, want %q", command, got, want)
		}
	}
}
