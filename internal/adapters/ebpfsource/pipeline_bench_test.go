//go:build linux && (amd64 || arm64)

/*
 * @file pipeline_bench_test.go
 * @brief Measures what one event costs outside the kernel on a machine that starts many short programs: from
 *        the bytes of the ring to the output that says nothing.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"encoding/binary"
	"io"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/santyxswc/shellwatch/internal/adapters/ecs"
	"github.com/santyxswc/shellwatch/internal/app"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// The shape of the load. It is that of a week of a machine where programs are
// written and built: five processes are created for every three programs that
// start, each of them ends, and nothing raises an alert.
const (
	// benchBuilders is how many programs that stay create the short ones, and
	// benchDepth how many processes each of them descends from.
	benchBuilders = 64
	benchDepth    = 8
	// benchLag is how many rounds a short process lives.
	benchLag = 8
	// benchRound is the number of events of one round, and benchBorn how many
	// of them create a process.
	benchRound = 13
	benchBorn  = 5
	// benchStep is the time between two events: about 3,400 of them a second.
	benchStep = 300_000
	// benchFirst is the time of the first event of the load, after those that
	// describe the machine.
	benchFirst = 1_000_000_000_000
)

// Where the fields that change from one record to the next are.
const (
	benchTsOffset     = int(unsafe.Offsetof(shellwatchSwEventHdr{}.TsNs))
	benchTaskOffset   = int(unsafe.Offsetof(shellwatchSwForkEvent{}.Task))
	benchProcOffset   = benchTaskOffset + int(unsafe.Offsetof(shellwatchSwTask{}.Proc))
	benchParentOffset = benchTaskOffset + int(unsafe.Offsetof(shellwatchSwTask{}.Parent))
	benchExitOffset   = int(unsafe.Offsetof(shellwatchSwExitEvent{}.Proc))
	benchStartOffset  = int(unsafe.Offsetof(shellwatchSwProcKey{}.StartNs))
	benchPidOffset    = int(unsafe.Offsetof(shellwatchSwProcKey{}.Pid))
)

// noPods is a node that knows no pod.
type noPods struct{}

// Pod finds nothing.
func (noPods) Pod(string) (namespace, name string, found bool) {
	return "", "", false
}

// Container finds nothing.
func (noPods) Container(string, string, string, string) (container string, found bool) {
	return "", false
}

// benchLoad writes the records of the load, one after another, as the kernel
// would. Every record is written over the one before, as the reader of the
// ring does.
//
// A round is thirteen events. A builder creates a process that starts git; a
// second one that starts a shell with a command, which creates a third that
// starts a compiler with arguments that do not fit; and two more that start
// nothing. Then the five processes that were created eight rounds before end.
type benchLoad struct {
	n uint64
	// The records that are written over: a process that a builder creates, one
	// that the shell creates, the three programs and the end of a process.
	fork, forkOfShell, git, shell, compiler, exit []byte
}

// newBenchLoad returns the load at its first event.
func newBenchLoad(tb testing.TB) *benchLoad {
	tb.Helper()
	task := func(comm string, exe uint64) shellwatchSwTask {
		t := shellwatchSwTask{
			Exe: shellwatchSwFileId{Dev: 8, Ino: exe}, ExeSize: 1_000_000 + exe, ExeMode: 0o100755,
			CgroupId: benchGroup, Uid: 1000, Euid: 1000, MntNs: 4026531841, PidNs: 4026531836,
			Stdio: [3]shellwatchSwFd{wireTerminal(), wireTerminal(), wireTerminal()},
		}
		fill(t.Comm[:], comm)
		return t
	}
	exec := func(comm string, exe uint64, filename, args string) []byte {
		rec := shellwatchSwExecEvent{
			Hdr: wireHdr(shellwatchSwEventKindSW_EVENT_EXEC), Task: task(comm, exe),
			ArgsLen: uint32(min(len(args), len(shellwatchSwExecEvent{}.Args))), //nolint:gosec // at most the size of the area
		}
		if len(args) > len(rec.Args) {
			rec.Flags |= execArgsTruncated
		}
		fill(rec.Filename[:], filename)
		fill(rec.ExeName[:], filename[strings.LastIndexByte(filename, '/')+1:])
		fill(rec.Args[:], args)
		return serialise(tb, rec)
	}
	fork := func(comm string, exe uint64) []byte {
		return serialise(tb, shellwatchSwForkEvent{Hdr: wireHdr(shellwatchSwEventKindSW_EVENT_FORK), Task: task(comm, exe)})
	}
	compile := "cc\x00-O2\x00-Wall\x00-Wextra\x00" + strings.Repeat("-I/home/dev/src/project/include/generated\x00", 12) + "-c\x00main.c\x00"
	return &benchLoad{
		fork:        fork("make", 100),
		forkOfShell: fork("sh", 102),
		git:         exec("git", 101, "/usr/bin/git", "git\x00status\x00--porcelain\x00"),
		shell:       exec("sh", 102, "/bin/sh", "sh\x00-c\x00cc -O2 -Wall -Wextra -c main.c -o main.o\x00"),
		compiler:    exec("cc", 103, "/usr/bin/cc", compile),
		exit:        serialise(tb, wireExit(0)),
	}
}

// benchGroup is the control group of every process of the load.
const benchGroup = 4242

// benchTime is the time of event n of the load.
func benchTime(n uint64) uint64 {
	return benchFirst + n*benchStep
}

// benchBuilder returns the builder of a round.
func benchBuilder(round uint64) domain.ProcKey {
	i := round % benchBuilders
	return domain.ProcKey{PID: uint32(1000 + i), StartNs: 1000 + i} //nolint:gosec // a small number
}

// benchChild returns process slot of a round: the one that starts git, the one
// that starts the shell, the one that the shell creates, and the two that
// start nothing. A process starts at the time of the event that creates it.
func benchChild(round uint64, slot int) domain.ProcKey {
	at := [benchBorn]uint64{0, 2, 4, 6, 7}[slot]
	id := round*benchBorn + uint64(slot) //nolint:gosec // a small number
	return domain.ProcKey{PID: uint32(100_000 + id%30_000), StartNs: benchTime(round*benchRound + at)}
}

// put writes the key of a process into a record.
func put(rec []byte, at int, key domain.ProcKey) {
	binary.LittleEndian.PutUint64(rec[at+benchStartOffset:], key.StartNs)
	binary.LittleEndian.PutUint32(rec[at+benchPidOffset:], key.PID)
}

// next returns the next record of the load. It is good until the next call.
func (l *benchLoad) next() []byte {
	round, step := l.n/benchRound, l.n%benchRound
	builder := benchBuilder(round)
	var rec []byte
	described := func(tmpl []byte, slot int, parent domain.ProcKey) {
		rec = tmpl
		put(rec, benchProcOffset, benchChild(round, slot))
		put(rec, benchParentOffset, parent)
	}
	switch step {
	case 0:
		described(l.fork, 0, builder)
	case 1:
		described(l.git, 0, builder)
	case 2:
		described(l.fork, 1, builder)
	case 3:
		described(l.shell, 1, builder)
	case 4:
		described(l.forkOfShell, 2, benchChild(round, 1))
	case 5:
		described(l.compiler, 2, benchChild(round, 1))
	case 6:
		described(l.fork, 3, builder)
	case 7:
		described(l.fork, 4, builder)
	default:
		rec = l.exit
		// The process that the shell created ends before the shell.
		slot := [benchBorn]int{0, 2, 1, 3, 4}[step-8]
		put(rec, benchExitOffset, benchChild(round-benchLag, slot))
	}
	binary.LittleEndian.PutUint64(rec[benchTsOffset:], benchTime(l.n))
	l.n++
	return rec
}

// benchPipeline returns what `shellwatch run -output ecs -metrics 5m` puts
// between the source and its output, on a machine that is already described:
// its control groups, and the builders with the processes they descend from.
// The load starts with the rounds whose processes have nothing to end yet.
func benchPipeline(tb testing.TB, load *benchLoad) app.EventSink {
	tb.Helper()
	table := proctable.New(proctable.Options{})
	out := ecs.NewWriter(io.Discard, ecs.Origin{Version: "bench", Run: "bench", Hostname: "bench"})
	engine := detect.New(table, detect.Options{})
	sink := app.NewCounter(app.NewTracker(table, app.NewPodNamer(table, table.Apply, noPods{}, app.NewDetector(engine, out, out))))

	emit := func(ev domain.Event) {
		if err := sink.Emit(ev); err != nil {
			tb.Fatalf("describe the machine: %v", err)
		}
	}
	emit(domain.Event{Kind: domain.KindCgroup, BootNs: 1, Cgroup: &domain.Cgroup{
		ID: benchGroup, Path: "/user.slice/user-1000.slice/user@1000.service/app.slice/app-terminal-1234.scope",
	}})
	// The first process of the machine, the ones of the session, a terminal
	// with its shell, and under it the builders.
	names := []string{"systemd", "systemd", "sshd", "tmux", "zsh", "npm", "node"}
	parent := domain.ProcKey{}
	terminal := wantTerminal()
	for i, name := range names[:benchDepth-1] {
		key := domain.ProcKey{PID: uint32(i + 1), StartNs: uint64(i + 1)} //nolint:gosec // a small number
		emit(domain.Event{Kind: domain.KindSnapshot, BootNs: 2, Snapshot: &domain.Snapshot{
			Process: domain.Process{
				Key: key, Parent: parent, UID: 1000, EUID: 1000, Comm: name, Exe: domain.FileID{Dev: 8, Ino: uint64(i + 1)}, //nolint:gosec // a small number
				ExeSize: 500_000, ExeMode: 0o100755, CgroupID: benchGroup, Stdio: [domain.StdioFDs]domain.Descriptor{terminal, terminal, terminal},
			},
			ExePath: "/usr/bin/" + name, Args: []string{name},
		}})
		parent = key
	}
	for i := range uint64(benchBuilders) {
		emit(domain.Event{Kind: domain.KindSnapshot, BootNs: 3, Snapshot: &domain.Snapshot{
			Process: domain.Process{
				Key: benchBuilder(i), Parent: parent, UID: 1000, EUID: 1000, Comm: "make", Exe: domain.FileID{Dev: 8, Ino: 100},
				ExeSize: 1_000_100, ExeMode: 0o100755, CgroupID: benchGroup, Stdio: [domain.StdioFDs]domain.Descriptor{terminal, terminal, terminal},
			},
			ExePath: "/usr/bin/make", Args: []string{"make", "-j8", "all"},
		}})
	}
	// Until a process is as old as those that end, there is none to end.
	for range benchLag {
		for range benchRound - benchBorn {
			ev, err := decode(load.next(), testClock)
			if err != nil {
				tb.Fatalf("decode the load: %v", err)
			}
			emit(ev)
		}
		load.n += benchBorn
	}
	return sink
}

// BenchmarkEvent measures one event of the load at three places: the records
// alone, which is what the other two have to be read against; the decoder; and
// the whole way of an event of `shellwatch run -output ecs -metrics 5m` that
// raises no alert, from the bytes of the ring to an output that has nothing to
// write. Reading the ring is not in it: that needs a kernel. The last number
// is how many times the memory was collected for a million events.
//
//	go test -run '^$' -bench Event -benchmem ./internal/adapters/ebpfsource/
func BenchmarkEvent(b *testing.B) {
	b.Run("records", func(b *testing.B) {
		load := newBenchLoad(b)
		load.n = benchLag * benchRound
		b.ReportAllocs()
		for b.Loop() {
			load.next()
		}
	})
	b.Run("decode", func(b *testing.B) {
		load := newBenchLoad(b)
		load.n = benchLag * benchRound
		b.ReportAllocs()
		for b.Loop() {
			if _, err := decode(load.next(), testClock); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("pipeline", func(b *testing.B) {
		load := newBenchLoad(b)
		sink := benchPipeline(b, load)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		b.ReportAllocs()
		for b.Loop() {
			ev, err := decode(load.next(), testClock)
			if err != nil {
				b.Fatal(err)
			}
			if err := sink.Emit(ev); err != nil {
				b.Fatal(err)
			}
		}
		// What the events leave behind is collected on the other processors,
		// in time that the first number does not have.
		runtime.ReadMemStats(&after)
		b.ReportMetric(float64(after.NumGC-before.NumGC)/float64(b.N)*1e6, "collections/Mevent")
	})
}

// TestBenchLoad checks that the load of the benchmark is what it says: every
// record parses, nothing is told about a process that is not known, every
// process that is created ends, and no alert is raised.
func TestBenchLoad(t *testing.T) {
	load := newBenchLoad(t)
	table := proctable.New(proctable.Options{})
	engine := detect.New(table, detect.Options{})
	sink := app.NewTracker(table, app.NewDetector(engine, noAlertsWanted{t}, discard{}))
	terminal := wantTerminal()
	for i := range uint64(benchBuilders) {
		_ = sink.Emit(domain.Event{Kind: domain.KindSnapshot, BootNs: 3, Snapshot: &domain.Snapshot{
			Process: domain.Process{Key: benchBuilder(i), Comm: "make", Stdio: [domain.StdioFDs]domain.Descriptor{terminal, terminal, terminal}},
		}})
	}
	kinds := make(map[domain.Kind]int)
	const rounds = 200
	for load.n < rounds*benchRound {
		if load.n < benchLag*benchRound && load.n%benchRound >= benchRound-benchBorn {
			load.n++
			continue
		}
		ev, err := decode(load.next(), testClock)
		if err != nil {
			t.Fatalf("record %d: %v", load.n-1, err)
		}
		kinds[ev.Kind]++
		if err := sink.Emit(ev); err != nil {
			t.Fatal(err)
		}
	}
	if kinds[domain.KindFork] != rounds*5 || kinds[domain.KindExec] != rounds*3 || kinds[domain.KindExit] != (rounds-benchLag)*5 {
		t.Errorf("events by kind = %v", kinds)
	}
	if stats := table.Stats(); stats.UnknownExits != 0 || stats.MissedExits != 0 || stats.Malformed != 0 {
		t.Errorf("table stats = %+v, want no hole", stats)
	}
	if alive, want := table.Alive(), benchBuilders+benchLag*benchBorn; alive != want {
		t.Errorf("%d processes alive, want %d", alive, want)
	}
}

// noAlertsWanted fails the test for any alert.
type noAlertsWanted struct{ t *testing.T }

// Alert fails the test.
func (n noAlertsWanted) Alert(a detect.Alert) error {
	n.t.Errorf("unexpected alert: %+v", a)
	return nil
}

// discard is a sink that drops every event.
type discard struct{}

// Emit drops the event.
func (discard) Emit(domain.Event) error {
	return nil
}
