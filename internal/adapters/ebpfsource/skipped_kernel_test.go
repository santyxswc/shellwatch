//go:build linux && (amd64 || arm64)

/*
 * @file skipped_kernel_test.go
 * @brief Integration tests of the hooks that the kernel skips: one copy does the work of the other, an event is
 *        reported once, and the ones that nobody reported are counted.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"os"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Each hook is taken off in every way it can be missing. With one copy left the
// event is reported once, as with both, and with none it is counted as lost.
func TestAnEventIsReportedOnceByWhicheverCopyOfItsHookRuns(t *testing.T) {
	requireKernel(t)
	hooks := map[domain.Kind]func(*Source) [2]*ebpf.Program{
		domain.KindFork: func(s *Source) [2]*ebpf.Program { return [2]*ebpf.Program{s.objs.SwFork, s.objs.SwForkSpare} },
		domain.KindExec: func(s *Source) [2]*ebpf.Program { return [2]*ebpf.Program{s.objs.SwExec, s.objs.SwExecSpare} },
		domain.KindExit: func(s *Source) [2]*ebpf.Program { return [2]*ebpf.Program{s.objs.SwExit, s.objs.SwExitSpare} },
	}
	for kind, copies := range hooks {
		for name, off := range map[string][]int{"both": nil, "the spare": {0}, "the first": {1}, "none": {0, 1}} {
			t.Run(kind.String()+" with "+name, func(t *testing.T) {
				w := watchAlone(t)
				for _, n := range off {
					detach(t, w.src, copies(w.src)[n])
				}
				// The end of the second process says that all that is reported
				// about the first one has been read.
				pid := pidOf(run(t, exec.Command(program(t, "true"))))
				marker := pidOf(run(t, exec.Command(program(t, "true"))))
				reported, counted := 0, uint64(0)
				count := func(ev domain.Event) {
					switch {
					case ev.Kind == domain.KindLoss:
						counted += ev.Loss.Lost[kind]
					case ev.Kind != kind:
					case ev.Kind == domain.KindFork && ev.Fork.Key.PID == pid,
						ev.Kind == domain.KindExec && ev.Exec.Key.PID == pid,
						ev.Kind == domain.KindExit && ev.Exit.Proc.PID == pid:
						reported++
					}
				}
				want := 1
				if len(off) < 2 {
					w.until("end of the marker", func(ev domain.Event) bool {
						count(ev)
						return ev.Kind == domain.KindExit && ev.Exit.Proc.PID == marker
					})
				} else {
					want = 0
					w.until("loss", func(ev domain.Event) bool { count(ev); return counted > 0 })
				}
				if reported != want {
					t.Errorf("reported %d times, want %d", reported, want)
				}
				if len(off) < 2 && counted != 0 {
					t.Errorf("%d counted as lost, want none", counted)
				}
			})
		}
	}
}

// The kernel skips a tracing program that was preempted halfway on the same
// CPU, so with many processes at once some events can go unseen. They must be
// counted. A change of credentials that was missed is noticed later, as
// credentials that nobody installed, and must not raise an alert.
func TestManyProcessesAtOnceAreReportedOnceEach(t *testing.T) {
	requireKernel(t)
	setuid := publicTrue(t)
	if err := os.Chmod(setuid, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	self := launcher(t)
	w := watchAlone(t)

	const workers, rounds = 16, 100
	pids := make([][]int, workers)
	var group sync.WaitGroup
	for n := range workers {
		group.Go(func() {
			for i := range rounds {
				cmd := asNobody(exec.Command(setuid))
				if act := []string{"", actDrop, actRestore, actCapable}[(n+i)%4]; act != "" {
					cmd = exec.Command(self)
					cmd.Env = append(os.Environ(), credsEnv+"="+act)
				}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%s: %v: %s", cmd.Path, err, out)
					return
				}
				pids[n] = append(pids[n], cmd.Process.Pid)
			}
		})
	}
	// The end of one more process, started after all the others are over, says
	// that everything before it has been read.
	var last atomic.Int64
	go func() {
		group.Wait()
		cmd := exec.Command("true")
		if err := cmd.Start(); err != nil {
			t.Errorf("run the marker: %v", err)
			return
		}
		last.Store(int64(cmd.Process.Pid))
		_ = cmd.Wait()
	}()

	// The events are read while the processes run, or the ring would fill up.
	changes, late, ended := 0, 0, make(map[uint32]bool)
	seen := make(map[domain.Kind]map[uint32]int)
	for _, kind := range []domain.Kind{domain.KindFork, domain.KindExec, domain.KindExit} {
		seen[kind] = make(map[uint32]int)
	}
	w.until("exit of the marker", func(ev domain.Event) bool {
		switch ev.Kind {
		case domain.KindCreds:
			changes++
			// The hook was skipped, and the change noticed afterwards.
			if ev.Creds.Found {
				late++
			}
			if ev.Creds.InPlace {
				t.Errorf("a change was taken for credentials written over: %+v", ev.Creds)
			}
		case domain.KindFork:
			seen[ev.Kind][ev.Fork.Key.PID]++
			delete(ended, ev.Fork.Key.PID)
		case domain.KindExec:
			seen[ev.Kind][ev.Exec.Key.PID]++
		case domain.KindExit:
			seen[ev.Kind][ev.Exit.Proc.PID]++
			ended[ev.Exit.Proc.PID] = true
		default:
		}
		marker := last.Load()
		return marker != 0 && ended[pidOf(int(marker))]
	})
	if want := workers * rounds * 3 / 4; changes < want*9/10 {
		t.Errorf("%d changes of credentials reported, want about %d", changes, want)
	}
	t.Logf("%d changes reported of the %d made, %d of them late", changes, workers*rounds*3/4, late)
	lost, err := w.src.Lost()
	if err != nil {
		t.Fatal(err)
	}
	for kind, times := range seen {
		unseen, twice := 0, 0
		for _, pid := range slices.Concat(pids...) {
			switch times[pidOf(pid)] {
			case 0:
				unseen++
			case 1:
			default:
				twice++
			}
		}
		t.Logf("%s: %d unseen, %d seen twice, of %d processes, and %d counted as lost", kind, unseen, twice, workers*rounds, lost[kind])
		if uint64(unseen) > lost[kind] {
			t.Errorf("%s: %d processes went unseen and the sensor counted %d", kind, unseen, lost[kind])
		}
		if twice != 0 {
			t.Errorf("%s: %d processes were reported more than once", kind, twice)
		}
	}
	for _, a := range w.alerts {
		if a.Rule == detect.UnearnedPrivilege || a.Rule == detect.TamperedCredentials {
			t.Errorf("%s about %s: %q", a.Rule, a.Process.Comm, a.Reasons)
		}
	}
}

// detach takes one program off its hook, which is what the process under test
// would see if the kernel skipped it.
func detach(t *testing.T, src *Source, prog *ebpf.Program) {
	t.Helper()
	if src == standing {
		t.Fatal("a test that takes a program off its hook needs a sensor of its own: the standing one is for every test")
	}
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	for i, l := range src.links {
		about, err := l.Info()
		if err != nil {
			t.Fatal(err)
		}
		if about.Program != id {
			continue
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		src.links = slices.Delete(src.links, i, i+1)
		return
	}
	t.Fatalf("%s is not attached", info.Name)
}
