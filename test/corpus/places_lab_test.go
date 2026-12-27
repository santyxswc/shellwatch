//go:build linux && (amd64 || arm64)

/*
 * @file places_lab_test.go
 * @brief Counts where the files are that the lab sees executed: in memory, in a directory of everybody, under
 *        somebody who is not root, with no name at all. It is how a rule about a place is measured before it is written.
 * @author Santiago Caicedo
 */

package corpus

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// places counts the executions that the lab saw, by where the file was.
type places struct {
	// all is every execution that said where its file was.
	all int
	// memory is those of a file on a file system that lives in memory, which
	// is what /tmp, /dev/shm and /run are on most machines.
	memory int
	// open is those of a file in a directory that anybody can write to.
	open int
	// foreign is those of a file in a directory that does not belong to root.
	foreign int
	// loose is those of a file that somebody who is not root can change: it
	// belongs to another user, or its group or everybody can write to it.
	loose int
	// nameless is those of a file with no name in any directory, and
	// anonymous those of them that were never in one.
	nameless, anonymous int
	// temporary is those asked for by a path below a directory for temporary
	// files, which is what a rule about places would read, and inTemporary
	// what their files were called, without repeating a name.
	temporary   int
	inTemporary []string
	// systems is how many there were on each kind of file system, and
	// inMemory what the files of those in memory were called.
	systems  map[uint32]int
	inMemory []string
}

// temporaryDirectories are where temporary files are kept.
var temporaryDirectories = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"}

// mostNames is how many names of files are kept of each kind.
const mostNames = 40

// noted adds a name to a list that has room and does not have it.
func noted(names []string, name string) []string {
	if len(names) >= mostNames || slices.Contains(names, name) {
		return names
	}
	return append(names, name)
}

// fileSystems are the names of the kinds of file system that a program is
// usually on, by the number the kernel knows each by.
var fileSystems = map[uint32]string{
	unix.TMPFS_MAGIC:           "tmpfs",
	unix.RAMFS_MAGIC:           "ramfs",
	unix.OVERLAYFS_SUPER_MAGIC: "overlay",
	unix.EXT4_SUPER_MAGIC:      "ext4",
	unix.BTRFS_SUPER_MAGIC:     "btrfs",
	unix.XFS_SUPER_MAGIC:       "xfs",
	unix.V9FS_MAGIC:            "9p",
	unix.FUSE_SUPER_MAGIC:      "fuse",
	unix.SQUASHFS_MAGIC:        "squashfs",
}

// count adds one execution. An execution that does not say where its file was,
// as that of a kernel thread, is left out.
func (p *places) count(x *domain.Exec) {
	if x.ExeFS == 0 {
		return
	}
	p.all++
	if p.systems == nil {
		p.systems = make(map[uint32]int)
	}
	p.systems[x.ExeFS]++
	if x.ExeFS == unix.TMPFS_MAGIC || x.ExeFS == unix.RAMFS_MAGIC {
		p.memory++
		p.inMemory = noted(p.inMemory, x.ExeName)
	}
	if slices.ContainsFunc(temporaryDirectories, func(dir string) bool { return strings.HasPrefix(x.Filename, dir) }) {
		p.temporary++
		p.inTemporary = noted(p.inTemporary, x.ExeName)
	}
	if x.Nameless {
		p.nameless++
		if x.Anonymous {
			p.anonymous++
		}
		// It has no directory to say anything about.
		return
	}
	if x.DirMode&unix.S_IWOTH != 0 {
		p.open++
	}
	if x.DirOwner != 0 {
		p.foreign++
	}
	if x.ExeOwner != 0 || x.ExeMode&(unix.S_IWGRP|unix.S_IWOTH) != 0 {
		p.loose++
	}
}

// String returns the counts as a Markdown table.
func (p *places) String() string {
	var b strings.Builder
	b.WriteString("| Executions | Of a file |\n| --- | --- |\n")
	row := func(n int, what string) { fmt.Fprintf(&b, "| %d | %s |\n", n, what) }
	row(p.all, "anywhere")
	row(p.temporary, "asked for by a path below /tmp, /var/tmp, /dev/shm or /run/user")
	row(p.memory, "on a file system in memory")
	row(p.open, "in a directory that anybody can write to")
	row(p.foreign, "in a directory that is not of root")
	row(p.loose, "that somebody who is not root can change")
	row(p.nameless, "with no name in any directory")
	row(p.anonymous, "that was never in a directory")

	b.WriteString("\nBy file system:")
	kinds := slices.Sorted(maps.Keys(p.systems))
	for _, kind := range kinds {
		name := fileSystems[kind]
		if name == "" {
			name = fmt.Sprintf("%#x", kind)
		}
		fmt.Fprintf(&b, " %s %d,", name, p.systems[kind])
	}
	fmt.Fprintf(&b, "\nThe files below a temporary directory: %q", p.inTemporary)
	fmt.Fprintf(&b, "\nThe files in memory: %q\n", p.inMemory)
	return b.String()
}
