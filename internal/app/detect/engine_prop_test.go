/*
 * @file engine_prop_test.go
 * @brief What must hold after any sequence of events, however hostile, with bounds small enough to be hit all
 *        the time.
 * @author Santiago Caicedo
 */

package detect

import (
	"math/rand/v2"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// decoder turns bytes into events drawn from a universe small enough for keys
// and pids to collide all the time.
type decoder struct{ data []byte }

// next returns a number below n taken from the data, or zero when it is over.
func (d *decoder) next(n int) int {
	if len(d.data) == 0 {
		return 0
	}
	v := int(d.data[0]) % n
	d.data = d.data[1:]
	return v
}

// key returns a process key, the zero key and keys with pid 0 included.
func (d *decoder) key() domain.ProcKey {
	return key(uint32(d.next(7)), uint64(d.next(3))) //nolint:gosec // small numbers
}

// descriptor returns one of the kinds of descriptor that matter to the rules.
func (d *decoder) descriptor() domain.Descriptor {
	switch d.next(9) {
	case 1:
		return ttyFD()
	case 2:
		return pipeFD()
	case 3:
		return listenFD()
	case 4:
		return unixFD()
	case 5:
		return sockFD(domain.Socket{Family: domain.AFInet, Type: domain.SockDgram, Protocol: protoUDP, Local: localEnd})
	case 6, 7, 8:
		return tcpFD()
	default:
		return domain.Descriptor{}
	}
}

// file returns one of the files that processes run, the zero one included.
func (d *decoder) file() domain.FileID {
	files := []domain.FileID{toolFile, runnerFile, otherFile, {}}
	return files[d.next(len(files))]
}

// process returns the facts about a process.
func (d *decoder) process() domain.Process {
	names := []string{"", "sh", "nc", "python3"}
	modes := []uint32{trustedMode, trustedMode, trustedMode, 0o100775}
	return domain.Process{
		Key: d.key(), Parent: d.key(), Comm: names[d.next(len(names))], KernelThread: d.next(16) == 1,
		Exe: d.file(), ExeMode: modes[d.next(len(modes))], CgroupID: uint64(d.next(3)), //nolint:gosec // small numbers
		Stdio: [3]domain.Descriptor{d.descriptor(), d.descriptor(), d.descriptor()},
	}
}

// exceptions returns no set, or one that covers part of what the events can
// describe.
func (d *decoder) exceptions(tb testing.TB) *Exceptions {
	tb.Helper()
	if d.next(2) == 0 {
		return nil
	}
	return exceptionSet(tb,
		covering(func(ex *Exception) { ex.ID = "by-cgroup" }),
		covering(func(ex *Exception) {
			ex.ID, ex.Cgroup, ex.DescendsFrom = "by-lineage", "", &Image{File: runnerFile}
		}),
	)
}

// cred returns a set of credentials, root or not, with or without
// capabilities, in the initial user namespace or below it.
func (d *decoder) cred() domain.Cred {
	ids := []uint32{0, 1000, 1001}
	sets := []domain.CapSet{0, setUID, 0x7f, every}
	return domain.Cred{
		UID: ids[d.next(len(ids))], EUID: ids[d.next(len(ids))],
		SUID: ids[d.next(len(ids))], FSUID: ids[d.next(len(ids))],
		Effective: sets[d.next(len(sets))], Permitted: sets[d.next(len(sets))],
		UserNSLevel: uint32(d.next(3)), MapsRoot: d.next(2) == 0, //nolint:gosec // small numbers
	}
}

// creds returns a change of the credentials of a process.
func (d *decoder) creds() *domain.Creds {
	modes := []uint32{trustedMode, setUIDMode}
	runsAs := []uint32{0, 1000}
	return &domain.Creds{
		Process: d.process(), Old: d.cred(), New: d.cred(), InExec: d.next(2) == 1,
		Program: domain.Program{
			File: d.file(), Mode: modes[d.next(len(modes))], RunsAs: runsAs[d.next(len(runsAs))],
			Owner: runsAs[d.next(len(runsAs))], DirOwner: runsAs[d.next(len(runsAs))],
		},
		ProgramUnknown: d.next(8) == 1,
		Found:          d.next(3) == 1, InPlace: d.next(2) == 1,
	}
}

// code returns a file whose code a process is going to run.
func (d *decoder) code() *domain.Code {
	owners := []uint32{0, 1000, 1001}
	modes := []uint32{trustedMode, 0o100757}
	return &domain.Code{
		Process: d.process(), File: d.file(), Owner: owners[d.next(len(owners))], Group: owners[d.next(len(owners))], Mode: modes[d.next(len(modes))],
		Giver: domain.Program{Owner: owners[d.next(len(owners))]}, InExec: d.next(2) == 1, Executed: d.next(2) == 1,
		Helper: d.next(4) == 1,
	}
}

// event returns a fork, exec, exit, snapshot, change of credentials or file of
// code, at times without its payload.
func (d *decoder) event() domain.Event {
	kinds := []domain.Kind{domain.KindFork, domain.KindExec, domain.KindExit, domain.KindSnapshot, domain.KindCreds, domain.KindCode, domain.KindHelpers}
	ev := domain.Event{Kind: kinds[d.next(len(kinds))]}
	if d.next(32) == 1 {
		return ev
	}
	paths := []string{"", "/bin/sh", "/usr/bin/nc", "rel/python3.12"}
	switch ev.Kind {
	case domain.KindExec:
		ev.Exec = &domain.Exec{Process: d.process(), Filename: paths[d.next(len(paths))], Helper: d.next(4) == 1}
	case domain.KindFork:
		ev.Fork = &domain.Fork{Process: d.process()}
	case domain.KindExit:
		ev.Exit = &domain.Exit{Proc: d.key()}
	case domain.KindSnapshot:
		ev.Snapshot = &domain.Snapshot{Process: d.process(), ExePath: paths[d.next(len(paths))]}
	case domain.KindCreds:
		ev.Creds = d.creds()
	case domain.KindCode:
		ev.Code = d.code()
	case domain.KindHelpers:
		ev.Helpers = &domain.Helpers{Paths: []string{paths[d.next(len(paths))]}}
	}
	return ev
}

// checkEngine checks the bounds of the engine and that its indexes agree.
func checkEngine(tb testing.TB, e *Engine) {
	tb.Helper()
	s := e.Stats()
	if e.Open() > e.maxIncidents || len(e.members) > e.maxMembers {
		tb.Fatalf("%d incidents and %d members, bounds %d and %d", e.Open(), len(e.members), e.maxIncidents, e.maxMembers)
	}
	if s.Opened-s.Closed-s.Evicted != uint64(e.Open()) { //nolint:gosec // a length is not negative
		tb.Fatalf("opened %d - closed %d - evicted %d != open %d", s.Opened, s.Closed, s.Evicted, e.Open())
	}
	members := 0
	for el := e.incidents.Front(); el != nil; el = el.Next() {
		inc, ok := el.Value.(*incident)
		if !ok || inc.recent != el || len(inc.members) == 0 {
			tb.Fatalf("broken incident %+v", el.Value)
		}
		for k := range inc.members {
			if e.members[k] != inc || e.pids[k.PID] != k {
				tb.Fatalf("member %v of incident %d is not indexed", k, inc.id)
			}
		}
		members += len(inc.members)
	}
	if members != len(e.members) || len(e.pids) != len(e.members) {
		tb.Fatalf("%d members in incidents, %d indexed, %d pids", members, len(e.members), len(e.pids))
	}
}

// drive applies the events that data describes to a sensor, checking it after
// every step, and returns how many alerts were raised and how many findings
// exceptions covered.
func drive(tb testing.TB, data []byte) (raised, excepted int) {
	tb.Helper()
	d := &decoder{data: data}
	opts := Options{MaxIncidents: 1 + d.next(4), MaxMembers: 1 + d.next(6)}
	opts.Exceptions = d.exceptions(tb)
	s := newSensor(opts)
	// The groups the processes can be in: one below /jobs and one outside it.
	for id, path := range map[uint64]string{1: "/jobs/a", 2: "/elsewhere"} {
		s.apply(domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: id, Path: path}})
	}
	alerts := 0
	worst := map[uint64]Severity{}
	var before Stats
	for len(d.data) > 0 {
		for _, a := range s.apply(d.event()) {
			alerts++
			previous, seen := worst[a.Incident]
			switch {
			case a.Change != Opened && a.Change != Escalated, (a.Change == Opened) == seen:
				tb.Fatalf("change %s of incident %d, seen before %t", a.Change, a.Incident, seen)
			case a.Severity < SeverityLow || a.Severity > SeverityCritical || a.Severity < previous:
				tb.Fatalf("severity %d of incident %d after %d", a.Severity, a.Incident, previous)
			case a.Incident == 0 || a.Incident > s.engine.Stats().Opened:
				tb.Fatalf("incident %d of %d opened", a.Incident, s.engine.Stats().Opened)
			}
			worst[a.Incident] = a.Severity
		}
		checkEngine(tb, s.engine)
		got := s.engine.Stats()
		if got.Alerts != uint64(alerts) || got.Signals < got.Alerts { //nolint:gosec // a count
			tb.Fatalf("Stats() = %+v after %d alerts", got, alerts)
		}
		if got.Signals < before.Signals || got.Excepted < before.Excepted {
			tb.Fatalf("Stats() = %+v went back from %+v", got, before)
		}
		var hits uint64
		for _, h := range opts.Exceptions.Hits() {
			hits += h.Count
		}
		if hits != got.Excepted {
			tb.Fatalf("%d findings excepted and %d hits counted", got.Excepted, hits)
		}
		before = got
	}
	return alerts, int(before.Excepted) //nolint:gosec // a count
}

// randomBytes returns n bytes from rng.
func randomBytes(rng *rand.Rand, n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	return data
}

func TestArbitrarySequencesKeepTheEngineWithinItsBounds(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	alerts, excepted := 0, 0
	for range 200 {
		raised, covered := drive(t, randomBytes(rng, 3000))
		alerts, excepted = alerts+raised, excepted+covered
	}
	if alerts < 1000 || excepted < 100 {
		t.Errorf("only %d alerts and %d excepted findings: the sequences are not exercising the engine", alerts, excepted)
	}
}

func FuzzEngine(f *testing.F) {
	rng := rand.New(rand.NewPCG(9, 10))
	for range 16 {
		f.Add(randomBytes(rng, 400))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		drive(t, data[:min(len(data), 4096)])
	})
}
