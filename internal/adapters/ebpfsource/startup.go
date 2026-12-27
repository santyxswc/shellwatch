//go:build linux && (amd64 || arm64)

/*
 * @file startup.go
 * @brief Describes what already existed when the sensor started: the running processes, through a BPF task
 *        iterator, and the control groups, by walking the unified hierarchy.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// nsPerTick is the length of one tick of /proc start times: USER_HZ is 100 on
// every Linux architecture.
const nsPerTick = 10_000_000

// maxCgroups bounds the startup walk of the control groups, so that a tree
// that is absurdly large, or a mount that is not what it claims, cannot hold
// the sensor up.
const maxCgroups = 1 << 18

// snapshotProcesses runs the task iterator and returns one event per process
// that is running. The hooks are attached before this is called, so a process
// born meanwhile may show up both here and in the ring; that is harmless,
// while the opposite order would leave a hole.
func (s *Source) snapshotProcesses() ([]domain.Event, error) {
	it, err := link.AttachIter(link.IterOptions{Program: s.objs.SwSnapshot})
	if err != nil {
		return nil, wrapLoadError("attach the task iterator", err)
	}
	defer it.Close() //nolint:errcheck // nothing to do about a failed detach of a finished iterator

	rd, err := it.Open()
	if err != nil {
		return nil, fmt.Errorf("open the task iterator: %w", err)
	}
	defer rd.Close() //nolint:errcheck // read-only

	raw, err := io.ReadAll(rd)
	if err != nil {
		return nil, fmt.Errorf("read the task iterator: %w", err)
	}
	if len(raw)%snapshotSize != 0 {
		return nil, fmt.Errorf("the task iterator returned %d bytes, not a whole number of %d-byte records", len(raw), snapshotSize)
	}

	events := make([]domain.Event, 0, len(raw)/snapshotSize)
	for ; len(raw) > 0; raw = raw[snapshotSize:] {
		ev, err := decodeSnapshot(raw, s.clock)
		if err != nil {
			return nil, err
		}
		ev.Snapshot.ExePath = exePath(s.procRoot, ev.Snapshot.Key)
		ev.Snapshot.Args, ev.Snapshot.ArgsTruncated = cmdline(s.procRoot, ev.Snapshot.Key)
		events = append(events, ev)
	}
	return events, nil
}

// exePath asks /proc for the path of the image of a process. The identity of
// the image was read in the kernel; the path is only for people, and it is
// dropped when the pid no longer belongs to the same process.
func exePath(procRoot string, key domain.ProcKey) string {
	dir := filepath.Join(procRoot, strconv.FormatUint(uint64(key.PID), 10))
	path, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil || !stillThere(dir, key) {
		return ""
	}
	return path
}

// stillThere reports whether the pid a directory of /proc is about still
// belongs to the process with the given key. It is asked after reading from
// the directory: what was read is kept only if the answer is yes.
func stillThere(dir string, key domain.ProcKey) bool {
	stat, err := os.ReadFile(filepath.Join(dir, "stat")) //nolint:gosec // a path under /proc built from a pid
	if err != nil {
		return false
	}
	ticks, ok := startTicks(string(stat))
	return ok && ticks == key.StartNs/nsPerTick
}

// maxCmdline is how much of the arguments of a process that was already
// running is kept: as much as the kernel programs keep of an execution.
const maxCmdline = 512

// cmdline asks /proc for the arguments of a process that was already running,
// and reports whether they were longer than what is kept. An execution brings
// its arguments with it; a process found at startup has to be asked.
func cmdline(procRoot string, key domain.ProcKey) ([]string, bool) {
	dir := filepath.Join(procRoot, strconv.FormatUint(uint64(key.PID), 10))
	f, err := os.Open(filepath.Join(dir, "cmdline")) //nolint:gosec // a path under /proc built from a pid
	if err != nil {
		return nil, false
	}
	defer f.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(f, maxCmdline+1))
	if err != nil || len(raw) == 0 || !stillThere(dir, key) {
		return nil, false
	}
	truncated := len(raw) > maxCmdline
	if truncated {
		raw = raw[:maxCmdline]
	}
	// Every argument ends in a NUL. One that was cut short has none and is
	// kept as far as it goes.
	raw = bytes.TrimSuffix(raw, []byte{0})
	parts := bytes.Split(raw, []byte{0})
	args := make([]string, len(parts))
	for i, part := range parts {
		args[i] = string(part)
	}
	return args, truncated
}

// startTicks returns the start time, in ticks since boot, from the contents of
// a /proc/<pid>/stat file. The second field is the name of the process in
// parentheses and may itself hold spaces and parentheses, so fields are
// counted from the last closing one.
func startTicks(stat string) (uint64, bool) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, false
	}
	// After the name come state (field 3) and the rest; the start time is
	// field 22.
	fields := strings.Fields(stat[end+1:])
	const index = 22 - 3
	if len(fields) <= index {
		return 0, false
	}
	ticks, err := strconv.ParseUint(fields[index], 10, 64)
	return ticks, err == nil
}

// snapshotCgroups returns one event per control group of the unified hierarchy
// mounted at root. It refuses a root that is anything else: the ids would be
// the inode numbers of unrelated directories, and a process could be placed in
// a group, and so in a container, that it is not in.
func (s *Source) snapshotCgroups(root string) ([]domain.Event, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil {
		return nil, fmt.Errorf("look at the control group root: %w", &fs.PathError{Op: "statfs", Path: root, Err: err})
	}
	if st.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, fmt.Errorf("%s is not a mount of the unified control group hierarchy", strconv.Quote(root))
	}
	return s.walkCgroups(root)
}

// walkCgroups returns one event per directory under root, root included. The
// id the kernel gives a group is the inode number of its directory, which is
// how the paths found here meet the ids reported with every process.
func (s *Source) walkCgroups(root string) ([]domain.Event, error) {
	now, err := bootNow()
	if err != nil {
		return nil, err
	}
	var events []domain.Event
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// A group removed while the tree is walked is not an error.
			if errors.Is(err, fs.ErrNotExist) && path != root {
				return nil
			}
			return err
		}
		if !d.IsDir() {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			// The group went away between the listing and the stat.
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := "/"
		if rel != "." {
			name = "/" + filepath.ToSlash(rel)
		}
		if len(events) >= maxCgroups {
			return fmt.Errorf("more than %d control groups under %s", maxCgroups, root)
		}
		ev := s.clock.event(domain.KindCgroup, now)
		ev.Cgroup = &domain.Cgroup{ID: st.Ino, Path: name, Existing: true}
		events = append(events, ev)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk the control groups: %w", err)
	}
	return events, nil
}

// maxMountLine bounds one line of mountinfo. The options of a mount fit in a
// page, so real lines are far shorter.
const maxMountLine = 1 << 20

// cgroupRootInode is the inode number of the first directory of a hierarchy
// of control groups. Every other group has a higher one.
const cgroupRootInode = 1

// isCgroupRoot reports whether a directory is the first one of a hierarchy of
// control groups, and not a group somewhere below it.
func isCgroupRoot(path string) bool {
	var st unix.Stat_t
	return unix.Stat(path, &st) == nil && st.Ino == cgroupRootInode
}

// findCgroupRoot returns where the unified control group hierarchy is mounted,
// from the contents of a mountinfo file, or "" when it is not found. whole
// says whether a directory is the first one of the hierarchy.
//
// Only a mount of the whole hierarchy has the paths the kernel reports. On a
// machine that is the mount whose root, the fourth field, is "/". In a
// container it is not: there the mount with that root shows the groups of the
// container alone, as if they were all there is, and the whole hierarchy is
// seen only where the one of the machine was given to the container, with a
// root that mountinfo writes as a way up, such as /../../... So a mount of
// which whole says yes is taken before any other, whatever its root.
func findCgroupRoot(mountinfo io.Reader, whole func(path string) bool) string {
	sc := bufio.NewScanner(mountinfo)
	sc.Buffer(make([]byte, 0, 64<<10), maxMountLine)
	byRoot := ""
	for sc.Scan() {
		// 36 25 0:31 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw
		before, after, found := strings.Cut(sc.Text(), " - ")
		if !found {
			continue
		}
		fields := strings.Fields(before)
		fstype, _, _ := strings.Cut(after, " ")
		if fstype != "cgroup2" || len(fields) < 5 {
			continue
		}
		path := unescapeMount(fields[4])
		if whole(path) {
			return path
		}
		if byRoot == "" && fields[3] == "/" {
			byRoot = path
		}
	}
	return byRoot
}

// unescapeMount undoes the octal escapes mountinfo uses for space, tab,
// newline and backslash in a path.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n)) //nolint:gosec // parsed as eight bits
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
