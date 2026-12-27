//go:build linux && (amd64 || arm64)

/*
 * @file helpers.go
 * @brief Reads which programs the kernel is set up to start by itself, from the files where it says so.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// maxHelper bounds what is read of one setting. The longest is the line of
// core_pattern, which the kernel keeps in 128 bytes; a path has 4096 at most.
const maxHelper = 4096

// configuredHelpers returns the paths of the programs that the kernel starts by
// itself, as its settings have them. procRoot and sysRoot are where /proc and
// /sys are. A setting that this kernel does not have is one it does not use.
func configuredHelpers(procRoot, sysRoot string) []string {
	var paths []string
	add := func(path string) {
		if path != "" && !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	// Each of these holds a path and nothing else. The parameters of a module
	// are there only while it is loaded.
	for _, file := range []string{
		filepath.Join(procRoot, "sys/kernel/modprobe"),
		filepath.Join(sysRoot, "kernel/uevent_helper"),
		filepath.Join(sysRoot, "module/nfs/parameters/cache_getent"),
		filepath.Join(sysRoot, "module/nfsd/parameters/cltrack_prog"),
		filepath.Join(sysRoot, "module/drbd/parameters/usermode_helper"),
		filepath.Join(procRoot, "sys/fs/ocfs2/nm/hb_ctl_path"),
	} {
		add(setting(file))
	}
	// A whole command.
	add(firstWord(setting(filepath.Join(procRoot, "sys/kernel/poweroff_cmd"))))
	// The name of a file, or a command after a vertical bar.
	if command, ok := strings.CutPrefix(setting(filepath.Join(procRoot, "sys/kernel/core_pattern")), "|"); ok {
		add(firstWord(command))
	}
	// The old hierarchies of control groups have one each. They are mounted
	// next to one another, or alone. So has each processor, for its errors.
	for _, pattern := range []string{
		"fs/cgroup/release_agent",
		"fs/cgroup/*/release_agent",
		"devices/system/machinecheck/machinecheck*/trigger",
	} {
		files, err := filepath.Glob(filepath.Join(sysRoot, pattern))
		if err != nil {
			continue
		}
		for _, file := range files {
			add(setting(file))
		}
	}
	return paths
}

// setting returns what a file of settings says, without the end of the line. It
// is empty when it cannot be read.
func setting(file string) string {
	f, err := os.Open(file) //nolint:gosec // a fixed path under /proc or /sys
	if err != nil {
		return ""
	}
	defer f.Close() //nolint:errcheck // read-only
	data, err := io.ReadAll(io.LimitReader(f, maxHelper))
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(data), "\n")
}

// firstWord returns the program of a command.
func firstWord(command string) string {
	if words := strings.Fields(command); len(words) > 0 {
		return words[0]
	}
	return ""
}

// helpersEvent says what the kernel is set up to start.
func (s *Source) helpersEvent() (domain.Event, error) {
	now, err := bootNow()
	if err != nil {
		return domain.Event{}, err
	}
	ev := s.clock.event(domain.KindHelpers, now)
	ev.Helpers = &domain.Helpers{Paths: configuredHelpers(s.procRoot, "/sys")}
	return ev, nil
}
