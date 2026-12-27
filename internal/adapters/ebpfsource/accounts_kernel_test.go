//go:build linux && (amd64 || arm64)

/*
 * @file accounts_kernel_test.go
 * @brief Integration tests of the changes to the files of the accounts: what the kernel side reports about a file
 *        of /etc that is changed, however that is done and by whatever path, and what the rule says about it. The
 *        files are those of a tree made for the test, never the ones of the machine.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
	"github.com/santyxswc/shellwatch/test/labmachine"
)

// What a copy of the test binary changes, and how. See TestMain. The file is
// the one to change, and the other one is what the way needs: the file that
// takes the name, the name that is given, or the directory to take as root.
const (
	accountEnv      = "SHELLWATCH_TEST_ACCOUNT"
	accountFileEnv  = "SHELLWATCH_TEST_ACCOUNT_FILE"
	accountOtherEnv = "SHELLWATCH_TEST_ACCOUNT_OTHER"
)

// The ways a copy of the test binary changes a file.
const (
	changeAppend     = "append"           // opened only to write, at the end, and written
	changeWriteOnly  = "write-only"       // opened only to write, and closed
	changeReadWrite  = "read-write"       // opened to read and write, and written
	changeIdle       = "idle"             // opened to read and write, read, locked and closed
	changePositional = "pwrite"           // written at a position
	changeMapped     = "mmap"             // written through a shared mapping
	changeMapOnly    = "mmap-idle"        // mapped shared, and never written
	changeFtruncate  = "ftruncate"        // cut through a descriptor
	changeOpenTrunc  = "open-truncate"    // cut by the open itself
	changeTruncate   = "truncate"         // cut by its path
	changeCopyRange  = "copy-file-range"  // written by the kernel from another file
	changeURing      = "io-uring"         // written through io_uring
	changeRename     = "rename"           // a new file is given the name
	changeExchange   = "exchange"         // the name and another one swap their files
	changeLink       = "link"             // a file that exists is given the name too
	changeLinkOut    = "link-out"         // the file is given another name
	changeSymlink    = "symlink"          // a symbolic link is made with the name
	changeCreate     = "create"           // made, to read and write, and closed
	changeCreateFill = "create-write"     // made, to read and write, and written
	changeHold       = "hold"             // written and kept open until told
	changeLocked     = "locked-rename"    // .pwd.lock is taken, and then a new file is given the name
	changeLockFile   = "lock-file-rename" // a lock is made next to the file, and then the same
	changeThrice     = "thrice"           // three renames, three cuts and three writes
	changeInRoot     = "in-root"          // the other is taken as root directory, and the file is written
	changeStomp      = "stomp"            // written with the same length, and its time is put back
)

// useAccount changes a file in one of those ways and ends the process.
func useAccount(how, file, other string) {
	must := func(doing string, err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %s: %v\n", how, doing, err)
			os.Exit(1)
		}
	}
	open := func(flags int) int {
		fd, err := unix.Open(file, flags|unix.O_CLOEXEC, 0o600)
		must("open", err)
		return fd
	}
	line := []byte("lab:x:0:0::/:/bin/sh\n")
	write := func(fd int) {
		_, err := unix.Write(fd, line)
		must("write", err)
	}
	replace := func() {
		must("write the new file", os.WriteFile(other, line, 0o600))
		must("rename", unix.Rename(other, file))
	}
	switch how {
	case changeAppend:
		fd := open(unix.O_WRONLY | unix.O_APPEND)
		write(fd)
		must("close", unix.Close(fd))
	case changeWriteOnly:
		must("close", unix.Close(open(unix.O_WRONLY)))
	case changeReadWrite:
		fd := open(unix.O_RDWR)
		write(fd)
		must("close", unix.Close(fd))
	case changeIdle:
		fd := open(unix.O_RDWR)
		_, err := unix.Read(fd, make([]byte, 64))
		must("read", err)
		must("lock", unix.Flock(fd, unix.LOCK_EX))
		must("close", unix.Close(fd))
	case changePositional:
		fd := open(unix.O_RDWR)
		_, err := unix.Pwrite(fd, []byte("R"), 0)
		must("pwrite", err)
		must("close", unix.Close(fd))
	case changeMapped, changeMapOnly:
		fd := open(unix.O_RDWR)
		mem, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		must("mmap", err)
		if how == changeMapped {
			mem[0] = 'R'
		}
		must("munmap", unix.Munmap(mem))
		must("close", unix.Close(fd))
	case changeFtruncate:
		fd := open(unix.O_RDWR)
		must("ftruncate", unix.Ftruncate(fd, 1))
		must("close", unix.Close(fd))
	case changeOpenTrunc:
		must("close", unix.Close(open(unix.O_RDWR|unix.O_TRUNC)))
	case changeTruncate:
		must("truncate", unix.Truncate(file, 1))
	case changeCopyRange:
		from, err := unix.Open(other, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		must("open the other file", err)
		fd := open(unix.O_RDWR)
		_, err = unix.CopyFileRange(from, nil, fd, nil, 16, 0)
		must("copy_file_range", err)
		must("close", unix.Close(fd))
	case changeURing:
		fd := open(unix.O_RDWR)
		must("write through io_uring", ringWrite(fd, line))
		must("close", unix.Close(fd))
	case changeRename:
		replace()
	case changeExchange:
		must("write the other file", os.WriteFile(other, line, 0o600))
		must("exchange", unix.Renameat2(unix.AT_FDCWD, other, unix.AT_FDCWD, file, unix.RENAME_EXCHANGE))
	case changeLink:
		must("link", unix.Link(other, file))
	case changeLinkOut:
		must("link", unix.Link(file, other))
	case changeSymlink:
		must("symlink", unix.Symlink(other, file))
	case changeCreate, changeCreateFill:
		fd := open(unix.O_RDWR | unix.O_CREAT | unix.O_EXCL)
		if how == changeCreateFill {
			write(fd)
		}
		must("close", unix.Close(fd))
	case changeHold:
		fd := open(unix.O_RDWR)
		write(fd)
		fmt.Println("written")
		_, _ = os.Stdin.Read(make([]byte, 1))
		must("close", unix.Close(fd))
	case changeLocked:
		lock, err := unix.Open(filepath.Join(filepath.Dir(file), ".pwd.lock"), unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
		must("open the lock", err)
		must("lock", unix.Flock(lock, unix.LOCK_EX))
		replace()
	case changeLockFile:
		mine := file + "." + strconv.Itoa(os.Getpid())
		must("write the file of the lock", os.WriteFile(mine, []byte(strconv.Itoa(os.Getpid())), 0o600))
		must("make the lock", unix.Link(mine, file+".lock"))
		must("remove the file of the lock", unix.Unlink(mine))
		replace()
		must("remove the lock", unix.Unlink(file+".lock"))
	case changeThrice:
		for range 3 {
			replace()
		}
		for range 3 {
			must("truncate", unix.Truncate(file, 1))
		}
		for range 3 {
			fd := open(unix.O_WRONLY | unix.O_APPEND)
			write(fd)
			must("close", unix.Close(fd))
		}
	case changeStomp:
		fd := open(unix.O_RDWR)
		var st unix.Stat_t
		must("stat", unix.Fstat(fd, &st))
		_, err := unix.Pwrite(fd, []byte("R"), 0)
		must("pwrite", err)
		must("put the time back", unix.UtimesNanoAt(unix.AT_FDCWD, file, []unix.Timespec{st.Atim, st.Mtim}, 0))
		must("close", unix.Close(fd))
	case changeInRoot:
		must("chroot", unix.Chroot(other))
		must("chdir", unix.Chdir("/"))
		fd := open(unix.O_WRONLY | unix.O_APPEND)
		write(fd)
		must("close", unix.Close(fd))
	default:
		must("choose", fmt.Errorf("unknown way %q", how))
	}
	os.Exit(0)
}

// The numbers of io_uring that ringWrite needs, from
// include/uapi/linux/io_uring.h.
const (
	ringOpWrite     = 23
	ringEnterEvents = 1
	ringOffSQRing   = 0
	ringOffSQEs     = 0x10000000
	ringSQESize     = 64
)

// ringParams is struct io_uring_params: the kernel fills in where the parts of
// the ring are.
type ringParams struct {
	SQEntries, CQEntries, Flags, SQThreadCPU, SQThreadIdle, Features, WQFd uint32
	Resv                                                                   [3]uint32
	SQOff                                                                  struct {
		Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
		UserAddr                                                        uint64
	}
	CQOff struct {
		Head, Tail, RingMask, RingEntries, Overflow, CQEs, Flags, Resv1 uint32
		UserAddr                                                        uint64
	}
}

// ringWrite writes data to a file through io_uring: one request, with no
// write system call at all. It returns unix.ENOSYS on a kernel without it.
func ringWrite(fd int, data []byte) error {
	var p ringParams
	ring, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&p)), 0)
	if errno != 0 {
		return errno
	}
	defer unix.Close(int(ring)) //nolint:errcheck // the process ends
	sq, err := unix.Mmap(int(ring), ringOffSQRing, int(p.SQOff.Array)+4*int(p.SQEntries), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	sqes, err := unix.Mmap(int(ring), ringOffSQEs, ringSQESize*int(p.SQEntries), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	// One request: write these bytes to the descriptor, at its position.
	sqes[0] = ringOpWrite
	*(*int32)(unsafe.Pointer(&sqes[4])) = int32(fd) //nolint:gosec // a descriptor
	*(*uint64)(unsafe.Pointer(&sqes[8])) = ^uint64(0)
	*(*uint64)(unsafe.Pointer(&sqes[16])) = uint64(uintptr(unsafe.Pointer(&data[0])))
	*(*uint32)(unsafe.Pointer(&sqes[24])) = uint32(len(data)) //nolint:gosec // a few bytes
	*(*uint32)(unsafe.Pointer(&sq[p.SQOff.Array])) = 0
	*(*uint32)(unsafe.Pointer(&sq[p.SQOff.Tail]))++
	if _, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, ring, 1, 1, ringEnterEvents, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// machine returns a tree with an /etc of its own, and the options that make
// the sensor take it for the root directory of the machine.
func machine(t *testing.T) (*labmachine.Machine, Options) {
	t.Helper()
	m, err := labmachine.New(rootDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	return m, Options{RootOf: m.PID()}
}

// altering returns the command of a copy of a program of the tests that
// changes a file. self is the copy to run: the test binary itself when it is
// empty.
func altering(t *testing.T, self, how, file, other string) *exec.Cmd {
	t.Helper()
	if self == "" {
		var err error
		if self, err = os.Executable(); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), accountEnv+"="+how, accountFileEnv+"="+file, accountOtherEnv+"="+other)
	cmd.Stderr = os.Stderr
	return cmd
}

// changesBy returns what was reported about the files that a process changed,
// once the process and a second one that is started after it are over: a file
// is looked at again when it is closed, and that can be after its process
// ended.
func (r *recorder) changesBy(pid int) []*domain.AccountChange {
	r.t.Helper()
	r.exit(pid)
	r.exit(run(r.t, exec.Command(program(r.t, "true"))))
	var found []*domain.AccountChange
	for _, ev := range r.seen {
		if ev.Kind == domain.KindAccount && ev.Account.Key.PID == pidOf(pid) {
			found = append(found, ev.Account)
		}
	}
	return found
}

// said writes a change in a few words, for the tests to compare.
func said(c *domain.AccountChange) string {
	out := c.Path() + " " + c.How.String()
	if c.Created {
		out += " created"
	}
	if c.WriteOnly {
		out += " write-only"
	}
	if c.Mapped {
		out += " mapped"
	}
	if c.Other != "" {
		out += " other=" + c.Other
	}
	if c.OtherHere {
		out += " here"
	}
	return out
}

// allSaid writes a list of changes, one after another.
func allSaid(changes []*domain.AccountChange) string {
	words := make([]string, len(changes))
	for i, c := range changes {
		words[i] = said(c)
	}
	return strings.Join(words, "; ")
}

func TestAChangeToAFileOfEtcIsReportedHoweverItIsMade(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	r := record(t, opts)
	etc := m.Etc()
	outside := t.TempDir()
	for _, tt := range []struct {
		how, file, other string
		// fresh says that the file must not be there before.
		fresh bool
		want  string
	}{
		{how: changeAppend, file: "passwd", want: "/etc/passwd opened write-only"},
		{how: changeWriteOnly, file: "passwd", want: "/etc/passwd opened write-only"},
		{how: changeReadWrite, file: "shadow", want: "/etc/shadow written"},
		{how: changePositional, file: "group", want: "/etc/group written"},
		{how: changeMapped, file: "gshadow", want: "/etc/gshadow written mapped"},
		{how: changeMapOnly, file: "gshadow", want: "/etc/gshadow written mapped"},
		{how: changeFtruncate, file: "sudoers", want: "/etc/sudoers written"},
		{how: changeOpenTrunc, file: "passwd", want: "/etc/passwd written"},
		{how: changeTruncate, file: "passwd", want: "/etc/passwd cut"},
		{how: changeCopyRange, file: "passwd", other: filepath.Join(etc, "group"), want: "/etc/passwd written"},
		{how: changeURing, file: "passwd", want: "/etc/passwd written"},
		{
			how: changeRename, file: "passwd", other: filepath.Join(etc, "passwd+"),
			want: "/etc/passwd+ opened created write-only; /etc/passwd renamed other=passwd+ here",
		},
		{how: changeRename, file: "shadow", other: filepath.Join(outside, "new"), want: "/etc/shadow renamed other=new"},
		{
			how: changeExchange, file: "group", other: filepath.Join(etc, "group.new"),
			want: "/etc/group.new opened created write-only; /etc/group renamed other=group.new here; /etc/group.new renamed other=group here",
		},
		{how: changeLink, file: "doas.conf", other: filepath.Join(etc, "sudoers"), fresh: true, want: "/etc/doas.conf linked other=sudoers here"},
		{how: changeLinkOut, file: "passwd", other: filepath.Join(m.Root, "elsewhere"), want: "/etc/passwd linked-out other=elsewhere"},
		{how: changeSymlink, file: "doas.conf", other: "/tmp/somewhere", fresh: true, want: "/etc/doas.conf symlinked other=/tmp/somewhere"},
		{how: changeCreate, file: "sudoers.d/lab", fresh: true, want: "/etc/sudoers.d/lab opened created"},
		{how: changeCreateFill, file: "sudoers.d/lab", fresh: true, want: "/etc/sudoers.d/lab opened created; /etc/sudoers.d/lab written created"},
		{how: changeAppend, file: "sudoers.d/lab", want: "/etc/sudoers.d/lab opened write-only"},
		{
			how: changeRename, file: "sudoers.d/lab", other: filepath.Join(etc, "sudoers.d", "lab.tmp"),
			want: "/etc/sudoers.d/lab.tmp opened created write-only; /etc/sudoers.d/lab renamed other=lab.tmp here",
		},
		{how: changeTruncate, file: "sudoers.d/lab", want: "/etc/sudoers.d/lab cut"},
	} {
		t.Run(tt.how+" of "+tt.file, func(t *testing.T) {
			file := filepath.Join(etc, tt.file)
			if tt.fresh {
				_ = os.Remove(file)
			}
			cmd := altering(t, "", tt.how, file, tt.other)
			if err := cmd.Run(); err != nil {
				if tt.how == changeURing && cmd.ProcessState.ExitCode() == 1 && !ringWorks() {
					t.Skip("this kernel has no io_uring")
				}
				t.Fatal(err)
			}
			if tt.how == changeURing {
				// The ring lets go of the file when the kernel takes the
				// ring apart, which can be after the process ended.
				r.wait("write through io_uring", func(ev domain.Event) bool {
					return ev.Kind == domain.KindAccount && ev.Account.Key.PID == pidOf(cmd.Process.Pid)
				})
			}
			got := r.changesBy(cmd.Process.Pid)
			if allSaid(got) != tt.want {
				t.Fatalf("reported %q, want %q", allSaid(got), tt.want)
			}
			last := got[len(got)-1]
			if last.Key.PID != pidOf(cmd.Process.Pid) || last.EUID != 0 || last.Comm == "" || last.Exe.IsZero() {
				t.Errorf("the process is %+v", last.Process)
			}
			if tt.how == changeSymlink {
				return
			}
			var st unix.Stat_t
			name := file
			if tt.how == changeExchange {
				name = tt.other
			}
			if err := unix.Stat(name, &st); err != nil {
				t.Fatal(err)
			}
			// A new name is reported before it is there. The count is 32 bits
			// wide on arm64 and 64 on x86-64.
			links := uint64(st.Nlink) //nolint:unconvert // not a conversion on every architecture
			if tt.how == changeLink || tt.how == changeLinkOut {
				links--
			}
			if last.File.Ino != st.Ino || last.Owner != st.Uid || last.Mode != st.Mode || uint64(last.Links) != links {
				t.Errorf("the file is inode %d of %d with mode %o and %d name(s), want inode %d of %d with mode %o and %d",
					last.File.Ino, last.Owner, last.Mode, last.Links, st.Ino, st.Uid, st.Mode, links)
			}
		})
	}
}

// ringWorks reports whether this kernel takes a request for an io_uring.
func ringWorks() bool {
	var p ringParams
	ring, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&p)), 0)
	if errno != 0 {
		return false
	}
	_ = unix.Close(int(ring))
	return true
}

func TestAnOpenThatWritesNothingIsNotReported(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	r := record(t, opts)
	// The tools of the accounts open the file to read and write, lock it and
	// never write to it.
	pid := mustRun(t, altering(t, "", changeIdle, filepath.Join(m.Etc(), "passwd"), ""))
	if got := r.changesBy(pid); len(got) != 0 {
		t.Errorf("reported %q for an open that wrote nothing", allSaid(got))
	}
	// An open that only reads is not looked at.
	reader := mustRun(t, exec.Command(program(t, "cat"), filepath.Join(m.Etc(), "shadow")))
	if got := r.changesBy(reader); len(got) != 0 {
		t.Errorf("reported %q for a file that was read", allSaid(got))
	}
}

func TestAFileOfEtcIsFoundByWhereItIsWhateverPathLedThere(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	// Another mount of the directory, somewhere else.
	mounted := t.TempDir()
	if err := unix.Mount(m.Etc(), mounted, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(mounted, unix.MNT_DETACH) })
	linked := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(m.Etc(), linked); err != nil {
		t.Fatal(err)
	}
	r := record(t, opts)
	for _, tt := range []struct{ name, how, file, other string }{
		{"the root directory of a process, through /proc", changeAppend, fmt.Sprintf("/proc/%d/root/etc/passwd", m.PID()), ""},
		{"another mount of the directory", changeAppend, filepath.Join(mounted, "passwd"), ""},
		{"a symbolic link to the directory", changeAppend, filepath.Join(linked, "passwd"), ""},
		{"a process with the tree as its root, as a container that was given the directory", changeInRoot, "/etc/passwd", m.Root},
		{"a rename through another mount", changeRename, filepath.Join(mounted, "passwd"), filepath.Join(mounted, "passwd+")},
		{"a cut through /proc", changeTruncate, fmt.Sprintf("/proc/%d/root/etc/passwd", m.PID()), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pid := mustRun(t, altering(t, "", tt.how, tt.file, tt.other))
			got := r.changesBy(pid)
			if len(got) == 0 || got[len(got)-1].Path() != "/etc/passwd" {
				t.Fatalf("reported %q, want a change to /etc/passwd", allSaid(got))
			}
		})
	}
}

func TestAnEtcThatIsNotThatOfTheMachineIsNotReported(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	// What a container has: an /etc of its own, in a tree of its own.
	other, err := labmachine.New(rootDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	for _, dir := range []string{"etc/deeper", "sudoers.d", "srv/etc/sudoers.d"} {
		if err := os.MkdirAll(filepath.Join(m.Root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := record(t, opts)
	for _, file := range []string{
		filepath.Join(other.Etc(), "passwd"),
		filepath.Join(other.Etc(), "sudoers.d", "lab"),
		filepath.Join(m.Root, "etc/deeper/passwd"),
		filepath.Join(m.Root, "sudoers.d/lab"),
		filepath.Join(m.Root, "srv/etc/passwd"),
		filepath.Join(m.Root, "srv/etc/sudoers.d/lab"),
		filepath.Join(m.Root, "passwd"),
	} {
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pid := mustRun(t, altering(t, "", changeAppend, file, ""))
		if got := r.changesBy(pid); len(got) != 0 {
			t.Errorf("%s: reported %q", file, allSaid(got))
		}
	}
	// And the real one of the tree is, in the same run.
	pid := mustRun(t, altering(t, "", changeAppend, filepath.Join(m.Etc(), "passwd"), ""))
	if got := r.changesBy(pid); len(got) != 1 {
		t.Errorf("reported %q for the /etc of the machine, want one change", allSaid(got))
	}
}

func TestAChangeThatTheKernelDoesNotAllowIsNotReported(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	self := launcher(t)
	r := record(t, opts)
	passwd := filepath.Join(m.Etc(), "passwd")
	for _, tt := range []struct{ how, other string }{
		{changeAppend, ""},
		{changeTruncate, ""},
		{changeRename, filepath.Join(os.TempDir(), "shellwatch-not-allowed")},
		{changeSymlink, ""},
	} {
		file := passwd
		if tt.how == changeSymlink {
			file = filepath.Join(m.Etc(), "doas.conf")
		}
		cmd := asNobody(altering(t, self, tt.how, file, tt.other))
		cmd.Stderr = nil
		if err := cmd.Run(); err == nil {
			t.Fatalf("%s: an ordinary user changed a file of root", tt.how)
		}
		t.Cleanup(func() { _ = os.Remove(tt.other) })
		for _, c := range r.changesBy(cmd.Process.Pid) {
			if c.Role() != domain.NotAccount {
				t.Errorf("%s: reported %q for an attempt that the kernel refused", tt.how, said(c))
			}
		}
	}
}

// A known limit, measured so that it stays known. A write through an open
// that can also read is found when the file is closed, by the time of its last
// change and its length. A writer that keeps the length and puts the time back
// is not found.
func TestAWriteThatPutsTheTimeBackIsMissed(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	r := record(t, opts)
	passwd := filepath.Join(m.Etc(), "passwd")
	before, err := os.ReadFile(passwd)
	if err != nil {
		t.Fatal(err)
	}
	pid := mustRun(t, altering(t, "", changeStomp, passwd, ""))
	after, err := os.ReadFile(passwd)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) == string(before) {
		t.Fatal("the file was not written")
	}
	if got := r.changesBy(pid); len(got) != 0 {
		t.Errorf("reported %q: the limit that the documentation states is gone, say so there", allSaid(got))
	}
}

func TestAFileThatIsHeldOpenIsReportedWhenItIsClosed(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	r := record(t, opts)
	cmd := altering(t, "", changeHold, filepath.Join(m.Etc(), "passwd"), "")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Read(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	// It has written, and it holds the file. Everything up to the end of
	// another process is read: nothing is said yet.
	r.exit(run(t, exec.Command(program(t, "true"))))
	for _, ev := range r.seen {
		if ev.Kind == domain.KindAccount && ev.Account.Key.PID == pidOf(cmd.Process.Pid) {
			t.Fatalf("reported %q while the file was still open", said(ev.Account))
		}
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if got := allSaid(r.changesBy(cmd.Process.Pid)); got != "/etc/passwd written" {
		t.Errorf("reported %q once it was closed, want the write", got)
	}
}

func TestTheSameChangeAgainIsReportedAgain(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	r := record(t, opts)
	pid := mustRun(t, altering(t, "", changeThrice, filepath.Join(m.Etc(), "passwd"), filepath.Join(m.Etc(), "passwd+")))
	counts := map[domain.AccountHow]int{}
	for _, c := range r.changesBy(pid) {
		if c.Name == "passwd" {
			counts[c.How]++
		}
	}
	for _, how := range []domain.AccountHow{domain.AccountRenamed, domain.AccountCut, domain.AccountOpened} {
		if counts[how] != 3 {
			t.Errorf("%s was reported %d time(s), want 3", how, counts[how])
		}
	}
}

// Each hook is taken off in every way it can be missing. With one copy left the
// change is reported once, as with both. With none it is not reported, and it
// is not counted either: these hooks have no third program that counts what
// both copies missed.
func TestAChangeIsReportedOnceByWhicheverCopyOfItsHookRuns(t *testing.T) {
	requireKernel(t)
	hooks := map[string]func(*Source) [2]*ebpf.Program{
		changeAppend: func(s *Source) [2]*ebpf.Program {
			return [2]*ebpf.Program{s.objs.SwAccountOpen, s.objs.SwAccountOpenSpare}
		},
		changeReadWrite: func(s *Source) [2]*ebpf.Program {
			return [2]*ebpf.Program{s.objs.SwAccountClose, s.objs.SwAccountCloseSpare}
		},
		changeMapped: func(s *Source) [2]*ebpf.Program {
			return [2]*ebpf.Program{s.objs.SwAccountMap, s.objs.SwAccountMapSpare}
		},
		changeRename: func(s *Source) [2]*ebpf.Program {
			return [2]*ebpf.Program{s.objs.SwAccountRename, s.objs.SwAccountRenameSpare}
		},
		changeLinkOut: func(s *Source) [2]*ebpf.Program {
			return [2]*ebpf.Program{s.objs.SwAccountLink, s.objs.SwAccountLinkSpare}
		},
		changeSymlink: func(s *Source) [2]*ebpf.Program {
			return [2]*ebpf.Program{s.objs.SwAccountSymlink, s.objs.SwAccountSymlinkSpare}
		},
		changeTruncate: func(s *Source) [2]*ebpf.Program {
			return [2]*ebpf.Program{s.objs.SwAccountTruncate, s.objs.SwAccountTruncateSpare}
		},
	}
	for how, copies := range hooks {
		// With both copies it is every other test of this file.
		for name, off := range map[string][]int{"the spare": {0}, "the first": {1}, "none": {0, 1}} {
			t.Run(how+" with "+name, func(t *testing.T) {
				m, opts := machine(t)
				r := record(t, opts)
				for _, n := range off {
					detach(t, r.src, copies(r.src)[n])
				}
				file, other := filepath.Join(m.Etc(), "passwd"), filepath.Join(m.Root, "other")
				if how == changeSymlink {
					file = filepath.Join(m.Etc(), "doas.conf")
				}
				// Twice in a row, by two processes: what the first leaves
				// behind must not hide the second.
				for i := range 2 {
					if how == changeLinkOut {
						other = filepath.Join(m.Root, "other"+strconv.Itoa(i))
					}
					if how == changeSymlink {
						_ = os.Remove(file)
					}
					pid := mustRun(t, altering(t, "", how, file, other))
					reported := 0
					for _, c := range r.changesBy(pid) {
						if c.Name == filepath.Base(file) {
							reported++
						}
					}
					want := 1
					if len(off) == 2 {
						want = 0
					}
					// Without the hook of a mapping, the write is found
					// when the file is closed, on a file system that notes
					// the time of it.
					if how == changeMapped && len(off) == 2 && reported == 1 {
						reported = 0
					}
					if reported != want {
						t.Errorf("reported %d time(s), want %d", reported, want)
					}
				}
			})
		}
	}
}

// untrusted returns a copy of the test binary that belongs to an ordinary
// user: a program that somebody other than root can change.
func untrusted(t *testing.T) string {
	t.Helper()
	path := launcher(t)
	if err := os.Chown(path, nobodyUID, nobodyUID); err != nil {
		t.Fatal(err)
	}
	return path
}

// accountAlerts returns the alerts about a process by the rule of the
// accounts.
func accountAlerts(w *watcher, pid int) []detect.Alert {
	var found []detect.Alert
	for _, a := range w.about(pid) {
		if a.Rule == detect.AccountChange {
			found = append(found, a)
		}
	}
	return found
}

// worst returns the severity of the last alert of a list, which is that of its
// incident by then, or nothing when the list is empty.
func worst(alerts []detect.Alert) string {
	if len(alerts) == 0 {
		return "none"
	}
	return alerts[len(alerts)-1].Severity.String()
}

// settled reads events until a process that is started now is over, so that
// what a file said when it was closed has been read.
func (w *watcher) settled() {
	w.t.Helper()
	w.untilExit(run(w.t, exec.Command(program(w.t, "true"))))
}

func TestAChangeToTheAccountsRaisesAnAlertByHowItWasMade(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	self, foreign := launcher(t), untrusted(t)
	etc := m.Etc()
	if err := os.WriteFile(filepath.Join(etc, "sudoers.d", "admins"), []byte("%wheel ALL=(ALL) ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	w := watchWith(t, opts, nil)
	for _, tt := range []struct {
		name, how, file, other, want string
		// program is the copy that makes the change, and user who it runs as.
		program string
		user    int
		// loose lets everybody write to the file first.
		loose bool
	}{
		{name: "a new passwd is given the name, under the lock of the accounts", how: changeLocked, file: "passwd", other: "passwd+", want: "none"},
		{name: "the same under a lock made next to the file", how: changeLockFile, file: "shadow", other: "shadow+", want: "none"},
		{name: "a new passwd is given the name with no lock", how: changeRename, file: "passwd", other: "passwd.new", want: "medium"},
		{name: "a line is added to passwd where it is", how: changeAppend, file: "passwd", want: "medium"},
		{name: "shadow is written where it is", how: changeReadWrite, file: "shadow", want: "medium"},
		{name: "group is cut", how: changeTruncate, file: "group", want: "medium"},
		{name: "gshadow is written through memory", how: changeMapped, file: "gshadow", want: "medium"},
		{name: "passwd is opened to read and write, and not written", how: changeIdle, file: "passwd", want: "none"},
		{name: "passwd is given another name", how: changeLinkOut, file: "passwd", other: "../elsewhere", want: "medium"},
		{name: "passwd is given another name next to it", how: changeLink, file: "passwd.also", other: "passwd", want: "medium"},
		{name: "passwd is written under that other name", how: changeAppend, file: "passwd.also", want: "medium"},
		{name: "a new sudoers is given the name", how: changeRename, file: "sudoers", other: "sudoers.tmp", want: "low"},
		{name: "a line is added to sudoers where it is", how: changeAppend, file: "sudoers", want: "medium"},
		{name: "a new file is given a name in sudoers.d", how: changeRename, file: "sudoers.d/lab", other: "sudoers.d/lab.tmp", want: "low"},
		{name: "a file is made in sudoers.d and written", how: changeCreateFill, file: "sudoers.d/made", want: "low"},
		{name: "a file is made in sudoers.d and left empty", how: changeCreate, file: "sudoers.d/empty", want: "low"},
		{name: "a file that sudo does not read is made in sudoers.d", how: changeCreateFill, file: "sudoers.d/lab.dpkg-new", want: "none"},
		{name: "a file of sudoers.d is given a name that sudo does not read, and written under it", how: changeAppend, file: "sudoers.d/admins.bak", want: "medium"},
		{name: "doas.conf becomes a link", how: changeSymlink, file: "doas.conf", other: "/tmp/somewhere", want: "medium"},
		{name: "another file of /etc is written", how: changeAppend, file: "hostname", want: "none"},
		{name: "a new passwd under the lock, by a program that is not only root's", how: changeLocked, file: "passwd", other: "passwd+", program: foreign, want: "high"},
		{name: "a new sudoers by a program that is not only root's", how: changeRename, file: "sudoers", other: "sudoers.tmp", program: foreign, want: "high"},
		{name: "passwd is written by an ordinary user that it was opened to", how: changeAppend, file: "passwd", user: nobodyUID, loose: true, want: "high"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			file, other := filepath.Join(etc, tt.file), tt.other
			if other != "" && !filepath.IsAbs(other) {
				other = filepath.Join(etc, other)
			}
			switch tt.file {
			case "hostname":
				if err := os.WriteFile(file, []byte("lab\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			case "sudoers.d/admins.bak":
				// By a program of root, as the change itself: the name is
				// news of its own, and the write under it is one more.
				w.untilExit(mustRun(t, altering(t, self, changeLink, file, filepath.Join(etc, "sudoers.d", "admins"))))
			}
			if tt.loose {
				if err := os.Chmod(file, 0o666); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(file, 0o644) })
			}
			mark := len(w.alerts)
			program := tt.program
			if program == "" {
				program = self
			}
			cmd := altering(t, program, tt.how, file, other)
			if tt.user != 0 {
				asNobody(cmd)
			}
			pid := mustRun(t, cmd)
			w.untilExit(pid)
			w.settled()
			alerts := accountAlerts(w, pid)
			if got := worst(alerts); got != tt.want {
				t.Fatalf("severity %s, want %s: %+v", got, tt.want, w.alerts[mark:])
			}
			if len(alerts) == 0 {
				return
			}
			a := alerts[0]
			if a.Account == nil || a.Trigger != domain.KindAccount || a.Change != detect.Opened {
				t.Errorf("the alert is %s on %s about %+v", a.Change, a.Trigger, a.Account)
			}
			if !strings.Contains(a.Reasons[0], "/etc/") {
				t.Errorf("the first reason does not name the file: %q", a.Reasons)
			}
		})
	}
}

func TestAChangeToTheAccountsOnAConnectionJoinsItsIncident(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	self := launcher(t)
	passwd := filepath.Join(m.Etc(), "passwd")
	w := watchWith(t, opts, nil)

	// The program that changes the file has the connection itself.
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	cmd := altering(t, self, changeAppend, passwd, "")
	cmd.Stdin, cmd.Stdout = client, client
	pid := mustRun(t, cmd)
	w.untilExit(pid)
	alerts := w.about(pid)
	if len(alerts) != 2 || alerts[0].Rule != detect.DirectShell || alerts[1].Rule != detect.AccountChange {
		t.Fatalf("alerts = %+v, want one by R1 and then one by A1", alerts)
	}
	first, second := alerts[0], alerts[1]
	if second.Incident != first.Incident || second.Change != detect.Escalated || second.Severity != detect.SeverityHigh {
		t.Errorf("the second alert is %s, %s, in incident %d; want escalated, high, in incident %d",
			second.Change, second.Severity, second.Incident, first.Incident)
	}

	// A shell has the connection, and what it starts changes the file the way
	// the tools of the accounts do: under their lock. That raises nothing
	// anywhere else.
	client, _, _, _ = connected(t, "tcp4", "127.0.0.1:0")
	shell := exec.Command(program(t, "sh"), "-c", `"$0" </dev/null >/dev/null; exit $?`, self)
	shell.Env = append(os.Environ(), accountEnv+"="+changeLocked, accountFileEnv+"="+passwd, accountOtherEnv+"="+passwd+"+")
	shell.Stdin, shell.Stdout = client, client
	below := mustRun(t, shell)
	w.untilExit(below)
	var joined *detect.Alert
	for i := range w.alerts {
		a := &w.alerts[i]
		if a.Rule == detect.AccountChange && len(a.Lineage) > 1 && a.Lineage[1].Key.PID == pidOf(below) {
			joined = a
		}
	}
	if joined == nil {
		t.Fatalf("no alert about a change under the lock by a process of an incident: %+v", w.alerts)
	}
	if joined.Change != detect.Escalated || joined.Root.PID != pidOf(below) {
		t.Errorf("the alert is %s with root %d, want escalated in the incident of the shell %d", joined.Change, joined.Root.PID, below)
	}
}

func TestAnExceptionForTheProgramSilencesAChangeToTheAccounts(t *testing.T) {
	requireKernel(t)
	m, opts := machine(t)
	self, shell := launcher(t), program(t, "sh")
	sudoers := filepath.Join(m.Etc(), "sudoers")
	except := exceptions(t, strings.Replace(expected("accounts", self, shell), "rule: R1", "rule: A1", 1))
	w := watchWith(t, opts, except)

	// Below a shell, and then with no shell above it.
	cmd := exec.Command(shell, "-c", `"$0"; exit $?`, self)
	cmd.Env = append(os.Environ(), accountEnv+"="+changeAppend, accountFileEnv+"="+sudoers)
	cmd.Stderr = os.Stderr
	below := mustRun(t, cmd)
	w.untilExit(below)
	direct := mustRun(t, altering(t, self, changeAppend, sudoers, ""))
	w.untilExit(direct)
	for _, a := range w.alerts {
		if a.Rule == detect.AccountChange && len(a.Lineage) > 1 && a.Lineage[1].Key.PID == pidOf(below) {
			t.Errorf("an alert about a program that an exception names, where it names it: %+v", a)
		}
	}
	if alerts := accountAlerts(w, direct); len(alerts) != 1 {
		t.Errorf("%d alert(s) about the same program in another place, want 1", len(alerts))
	}
	for _, hit := range except.Hits() {
		if hit.Count != 1 {
			t.Errorf("the exception %s applied %d time(s), want 1", hit.ID, hit.Count)
		}
	}
}

func TestASensorThatRefusesLetsTheAccountsBeChanged(t *testing.T) {
	requireBlock(t)
	m, opts := machine(t)
	self := launcher(t)
	passwd := filepath.Join(m.Etc(), "passwd")
	before, err := os.ReadFile(passwd)
	if err != nil {
		t.Fatal(err)
	}
	opts.Block = refusing().Block
	w := watchWith(t, opts, nil)
	for _, tt := range []struct{ how, other, want string }{
		{changeAppend, "", "medium"},
		{changeRename, passwd + ".new", "medium"},
		{changeTruncate, "", "medium"},
	} {
		// mustRun fails the test if the copy could not change the file.
		pid := mustRun(t, altering(t, self, tt.how, passwd, tt.other))
		w.untilExit(pid)
		if got := worst(accountAlerts(w, pid)); got != tt.want {
			t.Errorf("%s: severity %s, want %s", tt.how, got, tt.want)
		}
	}
	after, err := os.ReadFile(passwd)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) == string(before) {
		t.Error("the file is as it was: something refused the changes")
	}
	if len(w.refused) != 0 {
		t.Errorf("%d execution(s) refused, want none: this rule only reports", len(w.refused))
	}
}

func TestTheRealEtcIsWatchedWhenNoTreeIsGiven(t *testing.T) {
	requireKernel(t)
	r := record(t, Options{})
	// Nothing is changed: the address of the root directory is read back, and
	// it must be there for the first process of the machine.
	var root uint64
	if err := r.src.objs.SwRootDir.Get(&root); err != nil {
		t.Fatal(err)
	}
	if root == 0 {
		t.Error("the root directory of the first process was not noted down")
	}
	// Reading the real files raises nothing.
	pid := mustRun(t, exec.Command(program(t, "cat"), "/etc/passwd", "/etc/group"))
	if got := r.changesBy(pid); len(got) != 0 {
		t.Errorf("reported %q for the files of the machine being read", allSaid(got))
	}
}
