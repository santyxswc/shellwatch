//go:build linux && (amd64 || arm64)

/*
 * @file source.go
 * @brief Loads and attaches the kernel programs and serves their records as domain events.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// pollInterval bounds how long Next waits on the ring before it looks at its
// context, and at the loss counters, again.
const pollInterval = 200 * time.Millisecond

// lossCheckEvery is how many records are served between two looks at the loss
// counters while the ring never runs empty, which is exactly when records are
// most likely to be dropped.
const lossCheckEvery = 1024

// Options tunes the kernel side before it is loaded.
type Options struct {
	// RingBytes is the size of the event ring. Zero keeps the size compiled
	// into the object. The kernel wants a power of two that is a multiple of
	// the page size.
	RingBytes uint32
	// CgroupRoot is where the unified control group hierarchy is mounted.
	// Empty means the mount listed in /proc/self/mountinfo, if any.
	CgroupRoot string
	// Block, when set, makes the kernel side refuse the execution that the
	// first detection calls critical. Open fails when the kernel cannot do it:
	// a sensor that was asked to refuse never goes on only watching.
	Block *Block
	// RootOf is the process whose root directory is taken for that of the
	// machine, where /etc is looked for. Zero means the first process. The
	// tests set it, to watch a tree of their own.
	RootOf uint32
}

// Block is what the kernel side decides a refusal with. Both lists come from
// the detection engine, so the two sides cannot read different ones.
type Block struct {
	// Shells are the names that say a program is a shell or a script
	// interpreter.
	Shells []string
	// Excepted are the programs that an exception names for the first
	// detection. The kernel side lets them through, and what they run.
	Excepted []domain.FileID
}

// Source is the live event source. It is not safe for concurrent use.
type Source struct {
	objs   shellwatchObjects
	links  []link.Link
	reader *ringbuf.Reader
	clock  bootClock
	record ringbuf.Record
	// procRoot is where procfs is mounted.
	procRoot string
	// startup holds the events that describe what already existed when the
	// source was opened. They are served before anything from the ring.
	startup []domain.Event
	// lost is the value of every loss counter the last time it was read, and
	// sinceLossCheck the records served since then.
	lost           map[shellwatchSwEventKind]uint64
	sinceLossCheck int
	// undecodable counts ring records that did not parse. It should stay at
	// zero: both ends are built from the same header.
	undecodable uint64

	// holders is the file iterator, attached once and read for every answer.
	holders *link.Iter
	// pending are the questions that wait to be answered, in the order they
	// were asked, and unasked counts the ones that did not fit.
	pending []domain.Question
	unasked uint64
	// wantedFiles and wantedProcs are what the maps of the iterator hold, to
	// take it out before the next question.
	wantedFiles []shellwatchSwFileId
	wantedProcs []uint32
}

// Open loads the programs into the running kernel, attaches them and takes
// the startup snapshot. The caller must Close the source to detach them.
func Open(opts Options) (*Source, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	if opts.Block != nil {
		if err := canBlock("/sys"); err != nil {
			return nil, err
		}
	}
	// Kernels before 5.11 account BPF memory against RLIMIT_MEMLOCK.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, wrapLoadError("lift the memlock limit", err)
	}

	clock, err := newBootClock()
	if err != nil {
		return nil, err
	}

	spec, err := loadShellwatch()
	if err != nil {
		return nil, fmt.Errorf("parse the embedded BPF object: %w", err)
	}
	if opts.RingBytes != 0 {
		spec.Maps[shellwatchMapSwEvents].MaxEntries = opts.RingBytes
	}

	if err := setOverlay(spec); err != nil {
		return nil, err
	}
	if err := setSelf(spec); err != nil {
		return nil, err
	}
	if opts.RootOf != 0 {
		if err := spec.Variables[shellwatchVarSwRootPid].Set(opts.RootOf); err != nil {
			return nil, fmt.Errorf("set the process that has the root directory of the machine: %w", err)
		}
	}

	s := &Source{clock: clock, procRoot: "/proc", lost: make(map[shellwatchSwEventKind]uint64)}
	if s.objs, err = load(spec, opts.Block != nil); err != nil {
		if opts.Block != nil {
			// The same programs load without the ones that refuse: say which
			// half the kernel did not take.
			if without := check(false); without == nil {
				return nil, fmt.Errorf("%w: %w", ErrCannotBlock, wrapLoadError("load the programs that refuse an execution", err))
			}
		}
		return nil, wrapLoadError("load the BPF programs", err)
	}
	if err := s.start(opts); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// start attaches the hooks and then describes what was already there. The
// order matters: with the hooks in place first, nothing that happens during
// the snapshot is missed, at the price of seeing some of it twice.
func (s *Source) start(opts Options) error {
	// The programs of a tracepoint run in the order they are attached: the one
	// that checks that an event was reported goes after those that report it.
	hooks := []hook{
		{"cgroup_mkdir", s.objs.SwCgroupMkdir},
		{"cgroup_rmdir", s.objs.SwCgroupRmdir},
		{"sched_process_fork", s.objs.SwFork},
		{"sched_process_fork", s.objs.SwForkSpare},
		{"sched_process_fork", s.objs.SwForkCheck},
		{"sched_process_exec", s.objs.SwExec},
		{"sched_process_exec", s.objs.SwExecSpare},
		{"sched_process_exec", s.objs.SwExecCheck},
		{"sched_process_exit", s.objs.SwExit},
		{"sched_process_exit", s.objs.SwExitSpare},
		{"sched_process_exit", s.objs.SwExitCheck},
		{"security_bprm_creds_for_exec", s.objs.SwExecPrepares},
		{"security_bprm_creds_from_file", s.objs.SwExecCreds},
		{"commit_creds", s.objs.SwCreds},
		{"commit_creds", s.objs.SwCredsSpare},
		{"security_bprm_creds_for_exec", s.objs.SwCodeExec},
		{"security_mmap_file", s.objs.SwCode},
		{"security_mmap_file", s.objs.SwCodeSpare},
		{"security_kernel_read_file", s.objs.SwModuleFile},
		{"security_kernel_read_file", s.objs.SwModuleFileSpare},
		{"security_kernel_load_data", s.objs.SwModuleMemory},
		{"security_kernel_load_data", s.objs.SwModuleMemorySpare},
		{"module_load", s.objs.SwModule},
		{"module_load", s.objs.SwModuleSpare},
		{"module_load", s.objs.SwModuleCheck},
		{"bpf_prog_kallsyms_add", s.objs.SwBpfTaken},
		{"bpf_prog_kallsyms_add", s.objs.SwBpfTakenSpare},
		{"security_bpf_prog", s.objs.SwBpf},
		{"security_bpf_prog", s.objs.SwBpfSpare},
		{"security_file_open", s.objs.SwAccountOpen},
		{"security_file_open", s.objs.SwAccountOpenSpare},
		{"locks_remove_file", s.objs.SwAccountClose},
		{"locks_remove_file", s.objs.SwAccountCloseSpare},
		{"security_mmap_file", s.objs.SwAccountMap},
		{"security_mmap_file", s.objs.SwAccountMapSpare},
		{"security_inode_rename", s.objs.SwAccountRename},
		{"security_inode_rename", s.objs.SwAccountRenameSpare},
		{"security_inode_link", s.objs.SwAccountLink},
		{"security_inode_link", s.objs.SwAccountLinkSpare},
		{"security_inode_symlink", s.objs.SwAccountSymlink},
		{"security_inode_symlink", s.objs.SwAccountSymlinkSpare},
		{"vfs_truncate", s.objs.SwAccountTruncate},
		{"vfs_truncate", s.objs.SwAccountTruncateSpare},
	}
	links, err := attach(hooks)
	s.links = append(s.links, links...)
	if err != nil {
		return err
	}

	// What refuses goes last: by then everything that reports is in place.
	if opts.Block != nil {
		if err := s.setBlock(opts.Block); err != nil {
			return err
		}
		if err := s.attachBlock(); err != nil {
			return err
		}
	}

	s.holders, err = link.AttachIter(link.IterOptions{Program: s.objs.SwHolders})
	if err != nil {
		return wrapLoadError("attach the file iterator", err)
	}
	s.reader, err = ringbuf.NewReader(s.objs.SwEvents)
	if err != nil {
		return fmt.Errorf("open the event ring: %w", err)
	}

	return s.describe(opts.CgroupRoot)
}

// describe queues the events that say what is there now: what the kernel lets
// the programs do, the control groups of the hierarchy mounted at root, or of
// the one this process sees when root is empty, and the processes.
func (s *Source) describe(root string) error {
	helpers, err := s.helpersEvent()
	if err != nil {
		return err
	}
	s.startup = append(s.startup, helpers)

	if root == "" {
		root = mountedCgroupRoot()
	}
	if root != "" {
		cgroups, err := s.snapshotCgroups(root)
		if err != nil {
			return err
		}
		s.startup = append(s.startup, cgroups...)
	}
	processes, err := s.snapshotProcesses()
	if err != nil {
		return err
	}
	s.startup = append(s.startup, processes...)
	return nil
}

// hook is one program and the name of what it is attached to: a tracepoint or
// a function of the kernel.
type hook struct {
	name string
	prog *ebpf.Program
}

// attach puts every program on its hook. It returns the links in the order of
// the list, and with a failure the ones that were made, for the caller to
// close, and the error of the first hook of the list that failed.
func attach(hooks []hook) ([]link.Link, error) {
	return each(hooks, func(h hook) (link.Link, error) {
		l, err := link.AttachTracing(link.TracingOptions{Program: h.prog})
		if err != nil {
			return nil, wrapLoadError("attach to "+h.name, attachFloor.explain(err))
		}
		return l, nil
	})
}

// each calls put for every hook and returns what it gave, in the order of the
// list. When put fails, the hooks of that name that come after are left out,
// and the error returned is that of the first hook of the list that failed.
//
// The programs of one hook are put one after another, in the order of the
// list. Different hooks are put at the same time. Some kernels, 6.6 among
// those of the test matrix, make the first program that is attached to a
// function wait about a tenth of a second, until every task has left the code
// that is replaced, and with fourteen functions one after another that was
// most of the two seconds the sensor took to start there. The waits of
// different functions overlap.
func each[T any](hooks []hook, put func(hook) (T, error)) ([]T, error) {
	got := make([]T, len(hooks))
	done := make([]bool, len(hooks))
	errs := make([]error, len(hooks))
	// The places in the list of the programs of each hook, by its name.
	var names []string
	byName := make(map[string][]int)
	for i, h := range hooks {
		if _, known := byName[h.name]; !known {
			names = append(names, h.name)
		}
		byName[h.name] = append(byName[h.name], i)
	}

	var wg sync.WaitGroup
	for _, name := range names {
		wg.Go(func() {
			for _, i := range byName[name] {
				if got[i], errs[i] = put(hooks[i]); errs[i] != nil {
					return
				}
				done[i] = true
			}
		})
	}
	wg.Wait()

	made := make([]T, 0, len(hooks))
	for i := range got {
		if done[i] {
			made = append(made, got[i])
		}
	}
	for _, err := range errs {
		if err != nil {
			return made, err
		}
	}
	return made, nil
}

// mountedCgroupRoot returns where this process sees the unified control group
// hierarchy, or "" when it does not.
func mountedCgroupRoot() string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	defer f.Close() //nolint:errcheck // read-only
	return findCgroupRoot(f, isCgroupRoot)
}

// mayUseBPF reports whether the calling thread holds a capability that opens
// bpf(2). When that cannot be read it says yes: the error is then shown as the
// kernel gave it.
func mayUseBPF() bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return true
	}
	has := func(c int) bool { return data[c/32].Effective&(1<<(c%32)) != 0 }
	return has(unix.CAP_BPF) || has(unix.CAP_SYS_ADMIN)
}

// wrapLoadError adds what was being done to err and, when the kernel refused
// for lack of privileges, makes the result match ErrPrivileges.
func wrapLoadError(doing string, err error) error {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return fmt.Errorf("%s: %w (%w)", doing, ErrPrivileges, err)
	}
	// Before it creates some maps the library asks the kernel whether it has
	// them, and takes any refusal for a kernel that is too old.
	if errors.Is(err, ebpf.ErrNotSupported) && !mayUseBPF() {
		return fmt.Errorf("%s: %w (%w)", doing, ErrPrivileges, err)
	}
	var verr *ebpf.VerifierError
	if errors.As(err, &verr) {
		// The short form hides the log; the verifier's own words are what
		// tells why a kernel rejected a program.
		return fmt.Errorf("%s: %w\nverifier log:\n%s", doing, err, strings.Join(verr.Log, "\n"))
	}
	return fmt.Errorf("%s: %w", doing, err)
}

// Next returns the next event: first what already existed when the source was
// opened, then what the kernel reports, in the order it happened. A Loss event
// is slipped in when some were not sent, and the answer to a question that is
// due comes before whatever waits in the ring. Next returns the context error
// when ctx is done and io.EOF once the source is closed.
func (s *Source) Next(ctx context.Context) (domain.Event, error) {
	if len(s.startup) > 0 {
		ev := s.startup[0]
		s.startup = s.startup[1:]
		return ev, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return domain.Event{}, err
		}
		if ev, answered, err := s.answerDue(); err != nil || answered {
			return ev, err
		}
		if s.sinceLossCheck >= lossCheckEvery {
			if ev, lost, err := s.lossEvent(); err != nil || lost {
				return ev, err
			}
		}

		s.reader.SetDeadline(time.Now().Add(s.untilDue(pollInterval)))
		err := s.reader.ReadInto(&s.record)
		switch {
		case err == nil:
		case errors.Is(err, os.ErrDeadlineExceeded):
			// The ring is empty: whatever was dropped was dropped before now.
			if ev, lost, err := s.lossEvent(); err != nil || lost {
				return ev, err
			}
			continue
		case errors.Is(err, ringbuf.ErrClosed):
			return domain.Event{}, io.EOF
		default:
			return domain.Event{}, fmt.Errorf("read the event ring: %w", err)
		}

		s.sinceLossCheck++
		ev, err := decode(s.record.RawSample, s.clock)
		if err != nil {
			s.undecodable++
			continue
		}
		return ev, nil
	}
}

// lossEvent reads the loss counters and, when any of them moved since the last
// time, returns a Loss event with the difference. The event is made here, not
// in the kernel, so its place in the stream is approximate: the hole is
// somewhere before it.
func (s *Source) lossEvent() (domain.Event, bool, error) {
	s.sinceLossCheck = 0
	delta := make(map[domain.Kind]uint64)
	for wire, kind := range wireKinds {
		total, err := s.lostOf(wire)
		if err != nil {
			return domain.Event{}, false, err
		}
		if total > s.lost[wire] {
			delta[kind] += total - s.lost[wire]
			s.lost[wire] = total
		}
	}
	if len(delta) == 0 {
		return domain.Event{}, false, nil
	}
	now, err := bootNow()
	if err != nil {
		return domain.Event{}, false, err
	}
	ev := s.clock.event(domain.KindLoss, now)
	ev.Loss = &domain.Loss{Lost: delta}
	return ev, true, nil
}

// lostOf returns how many records of one kind were not sent, on all CPUs.
func (s *Source) lostOf(wire shellwatchSwEventKind) (uint64, error) {
	var perCPU []uint64
	if err := s.objs.SwLost.Lookup(uint32(wire), &perCPU); err != nil {
		return 0, fmt.Errorf("read the loss counter of kind %d: %w", wire, err)
	}
	var total uint64
	for _, n := range perCPU {
		total += n
	}
	return total, nil
}

// Lost returns how many records were not sent since the source was opened, by
// kind, because the ring was full or because the kernel skipped the hook.
// Kinds that lost nothing are absent.
func (s *Source) Lost() (map[domain.Kind]uint64, error) {
	lost := make(map[domain.Kind]uint64)
	for wire, kind := range wireKinds {
		total, err := s.lostOf(wire)
		if err != nil {
			return nil, err
		}
		if total > 0 {
			lost[kind] += total
		}
	}
	return lost, nil
}

// Undecodable returns how many ring records were skipped because they did not
// parse.
func (s *Source) Undecodable() uint64 {
	return s.undecodable
}

// Close detaches the programs and releases the maps. It is safe to call on a
// partially opened source.
func (s *Source) Close() error {
	var errs []error
	if s.reader != nil {
		errs = append(errs, s.reader.Close())
	}
	for _, l := range s.links {
		errs = append(errs, l.Close())
	}
	s.links = nil
	if s.holders != nil {
		errs = append(errs, s.holders.Close())
		s.holders = nil
	}
	errs = append(errs, s.objs.Close())
	return errors.Join(errs...)
}
