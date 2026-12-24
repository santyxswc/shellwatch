/*
 * @file inquiry_test.go
 * @brief Tests of the inquiries of the engine: what it asks and when, what it concludes from the answers, and
 *        when it stops watching a process.
 * @author Santiago Caicedo
 */

package detect

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Readings of the boot clock used by the tests.
const (
	second = uint64(time.Second)
	start  = 100 * second
)

// Files of the pipes around the shell: the one it reads, the one it writes and
// a FIFO further on.
var (
	inPipe  = pipeAt(100, 0).File
	outPipe = pipeAt(101, 0).File
	fifo    = pipeAt(200, 0).File
)

// piped is the standard descriptors of a shell between two pipes.
var piped = [3]domain.Descriptor{pipeAt(100, forReading), pipeAt(101, forWriting), pipeAt(101, forWriting)}

// atNs sets the boot clock of an event.
func atNs(ns uint64, ev domain.Event) domain.Event {
	ev.BootNs = ns
	return ev
}

// shellEv returns the execution of an interactive shell between the two pipes.
func shellEv(ns uint64, k domain.ProcKey) domain.Event {
	return atNs(ns, execEv(k, initKey, "/bin/bash", piped))
}

// relayEv returns the execution of the program that stands at the other end,
// nc, at the time the tests begin at.
func relayEv() domain.Event {
	return atNs(start, execEv(relayKey, initKey, "/usr/bin/nc", [3]domain.Descriptor{}))
}

// answer returns the reply to a question: what it asked, and these open files.
func answer(ns uint64, q domain.Question, list ...domain.Holding) domain.Event {
	return domain.Event{Kind: domain.KindHoldings, BootNs: ns, Holdings: &domain.Holdings{
		Files: q.Files, Procs: q.Procs, Held: list,
	}}
}

// calledBack returns the reply to a question about nothing.
func calledBack(ns uint64) domain.Event { return answer(ns, domain.Question{}) }

// relayHeld returns what a relay of both pipes holds.
func relayHeld(k domain.ProcKey) []domain.Holding {
	return []domain.Holding{
		held(k, 0, pipeAt(101, forReading)),
		held(k, 1, pipeAt(100, forWriting)),
		held(k, 3, netAt(900, tcpFD())),
	}
}

// pipeHolders returns who holds the two pipes of the shell: the shell itself,
// the writer of its input and the reader of its output.
func pipeHolders(writer, rd domain.ProcKey) []domain.Holding {
	return []domain.Holding{
		held(shKey, 0, pipeAt(100, forReading)),
		held(shKey, 1, pipeAt(101, forWriting)),
		held(writer, 1, pipeAt(100, forWriting)),
		held(rd, 0, pipeAt(101, forReading)),
	}
}

// asks checks the questions the engine has, and takes them.
func (s sensor) asks(t *testing.T, want ...domain.Question) {
	t.Helper()
	if got := s.engine.Questions(); !reflect.DeepEqual(got, want) {
		t.Fatalf("questions = %+v, want %+v", got, want)
	}
}

// question takes the questions of the engine, which must be exactly one.
func (s sensor) question(t *testing.T) domain.Question {
	t.Helper()
	got := s.engine.Questions()
	if len(got) != 1 {
		t.Fatalf("questions = %+v, want one", got)
	}
	return got[0]
}

// aboutPipes is the first question about the shell between the two pipes.
func aboutPipes() domain.Question { return domain.Question{Files: []domain.FileID{inPipe, outPipe}} }

// aboutProcs is a question about these processes.
func aboutProcs(list ...domain.ProcKey) domain.Question { return domain.Question{Procs: list} }

// later is a call-back request.
func later(ns uint64) domain.Question { return domain.Question{NotBefore: ns} }

// relayed feeds a sensor the whole inquiry about a shell that starts at the
// time the tests begin at and whose two pipes one relay holds, and returns
// what the last answer raised.
func relayed(t *testing.T, s sensor) []Alert {
	t.Helper()
	s.none(t, shellEv(start, shKey))
	s.asks(t, aboutPipes())
	s.none(t, answer(start+1, aboutPipes(), pipeHolders(relayKey, relayKey)...))
	s.asks(t, aboutProcs(relayKey))
	return s.apply(answer(start+2, aboutProcs(relayKey), relayHeld(relayKey)...))
}

func TestAShellRelayedByOneProcessRaisesAnAlert(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, relayEv())
	s.asks(t)

	got := relayed(t, s)
	if len(got) != 1 {
		t.Fatalf("alerts = %+v, want one", got)
	}
	shell := shellEv(start, shKey).Exec.Process
	want := Alert{
		BootNs: start + 2, Incident: 1, Change: Opened, Severity: SeverityHigh,
		Rules: []Rule{RelayedShell}, Rule: RelayedShell,
		Reasons: []string{
			"standard input is a pipe and standard output is a pipe",
			"one process holds the other end of both, and a TCP socket connected to 10.0.0.9 port 4444",
			"the program is named like a shell or a script interpreter and was started to read what it runs " +
				"from standard input: bash",
		},
		Peer: remoteEnd, Trigger: domain.KindHoldings, Process: shell,
		Relays: []Relay{{
			Key: relayKey, Comm: "nc", ExePath: "/usr/bin/nc", Input: true, Output: true, Socket: tcpFD().Sock,
		}},
		Filename: "/bin/bash", Args: []string{"bash", "-i"}, ExePath: "/bin/bash",
		Lineage: []Ancestor{{Key: shKey, Comm: "bash", ExePath: "/bin/bash"}},
		Root:    shKey, Signals: 1,
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("alert = %+v\nwant    %+v", got[0], want)
	}
	// Found once, the shell is looked at again after a while and not at once.
	s.asks(t, later(steady(start+2)))
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 2}, 1)
	if _, member := s.engine.members[relayKey]; member || len(s.engine.members) != 1 {
		t.Errorf("members = %v, want the shell only", s.engine.members)
	}
}

// unconnected returns what a relay of both pipes holds before it connects.
func unconnected(k domain.ProcKey) []domain.Holding {
	list := relayHeld(k)
	list[2].Sock.Remote, list[2].Sock.Local = netip.AddrPort{}, netip.AddrPort{}
	list[2].Sock.State = 7 // TCP_CLOSE
	return list
}

func TestARelaySeenBeforeItConnectsIsLookedAtAgainUntilItsRemoteEndIsKnown(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, relayEv())
	look := func(now uint64, held []domain.Holding) []Alert {
		t.Helper()
		s.asks(t, aboutPipes())
		s.none(t, answer(now, aboutPipes(), pipeHolders(relayKey, relayKey)...))
		s.asks(t, aboutProcs(relayKey))
		return s.apply(answer(now, aboutProcs(relayKey), held...))
	}
	s.none(t, shellEv(start, shKey))
	got := look(start, unconnected(relayKey))
	if len(got) != 1 || got[0].Change != Opened || got[0].Peer.IsValid() {
		t.Fatalf("alerts = %+v, want one that opens an incident without a remote end", got)
	}

	// Still not connected: nothing new, and one more look is due.
	now := start + firstGaps[0]
	s.asks(t, later(now))
	s.none(t, calledBack(now))
	if got := look(now, unconnected(relayKey)); len(got) != 0 {
		t.Fatalf("alerts = %+v, want none", got)
	}

	now += firstGaps[1]
	s.asks(t, later(now))
	s.none(t, calledBack(now))
	got = look(now, relayHeld(relayKey))
	if len(got) != 1 || got[0].Change != Located || got[0].Peer != remoteEnd || got[0].Incident != 1 {
		t.Fatalf("alerts = %+v, want one that locates incident 1", got)
	}

	// Known now: it goes to the steady pace, and losing the connection is not
	// news.
	s.asks(t, later(steady(now)))
	now = steady(now)
	s.none(t, calledBack(now))
	if got := look(now, unconnected(relayKey)); len(got) != 0 {
		t.Errorf("alerts = %+v, want none", got)
	}
}

func TestAChainThroughAFIFOIsFollowedToTheRelayAtItsEnd(t *testing.T) {
	aboutFIFO := domain.Question{Files: []domain.FileID{fifo}}
	catHeld := []domain.Holding{held(catKey, 0, pipeAt(200, forReading)), held(catKey, 1, pipeAt(100, forWriting))}

	t.Run("one relay for both sides", func(t *testing.T) {
		s := newSensor(Options{})
		s.none(t, shellEv(start, shKey))
		s.asks(t, aboutPipes())
		s.none(t, answer(start, aboutPipes(), pipeHolders(catKey, relayKey)...))
		s.asks(t, aboutProcs(catKey, relayKey))
		relayEnd := []domain.Holding{
			held(relayKey, 0, pipeAt(101, forReading)),
			held(relayKey, 1, pipeAt(200, forWriting)),
			held(relayKey, 3, netAt(900, tcpFD())),
		}
		s.none(t, answer(start, aboutProcs(catKey, relayKey), slices.Concat(catHeld, relayEnd)...))
		s.asks(t, aboutFIFO)
		// The relay was asked about already: three questions are enough.
		a := s.one(t, answer(start, aboutFIFO, held(relayKey, 1, pipeAt(200, forWriting))))
		want := []Relay{{Key: relayKey, Input: true, Output: true, InputVia: catKey, Socket: tcpFD().Sock}}
		if a.Severity != SeverityHigh || !reflect.DeepEqual(a.Relays, want) {
			t.Errorf("alert = %+v, want high with relays %+v", a, want)
		}
		s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 3}, 1)
	})

	t.Run("another relay on the input side", func(t *testing.T) {
		s := newSensor(Options{})
		s.none(t, shellEv(start, shKey))
		s.asks(t, aboutPipes())
		s.none(t, answer(start, aboutPipes(), pipeHolders(catKey, relayKey)...))
		s.asks(t, aboutProcs(catKey, relayKey))
		out := []domain.Holding{held(relayKey, 0, pipeAt(101, forReading)), held(relayKey, 3, netAt(900, tcpFD()))}
		s.none(t, answer(start, aboutProcs(catKey, relayKey), slices.Concat(catHeld, out)...))
		s.asks(t, aboutFIFO)
		s.none(t, answer(start, aboutFIFO, held(secondKey, 1, pipeAt(200, forWriting))))
		s.asks(t, aboutProcs(secondKey))
		a := s.one(t, answer(start, aboutProcs(secondKey),
			held(secondKey, 1, pipeAt(200, forWriting)), held(secondKey, 3, netAt(901, tcpFD()))))
		want := []Relay{
			{Key: secondKey, Input: true, InputVia: catKey, Socket: tcpFD().Sock},
			{Key: relayKey, Output: true, Socket: tcpFD().Sock},
		}
		if a.Severity != SeverityMedium || !reflect.DeepEqual(a.Relays, want) {
			t.Errorf("alert = %+v, want medium with relays %+v", a, want)
		}
		s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 4}, 1)
	})
}

// halfway feeds a sensor one inquiry in which only the input of the shell
// leads to the network, starting with the question that is already there.
func halfway(t *testing.T, s sensor, now uint64) {
	t.Helper()
	s.asks(t, aboutPipes())
	s.none(t, answer(now, aboutPipes(), pipeHolders(relayKey, otherKey)...))
	s.asks(t, aboutProcs(relayKey, otherKey))
	s.none(t, answer(now, aboutProcs(relayKey, otherKey),
		held(relayKey, 1, pipeAt(100, forWriting)), held(relayKey, 3, netAt(900, tcpFD())),
		held(otherKey, 0, pipeAt(101, forReading)),
	))
}

func TestAShellRelayedOnOneSideOnlyIsLookedAtAgainAndAgain(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))

	now := start
	const looks = 4
	for i := range looks {
		halfway(t, s, now)
		next := steady(now)
		if i < len(firstGaps) {
			next = now + firstGaps[i]
		}
		s.asks(t, later(next))
		now = next
		// Nothing is asked before the time.
		s.none(t, atNs(now-1, exitEv(catKey)))
		s.asks(t)
		s.none(t, calledBack(now))
	}
	s.asks(t, aboutPipes())
	s.check(t, Stats{Asked: 2*looks + 1}, 0)
}

func TestAnyEventAtTheTimeOfTheNextLookOpensIt(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	halfway(t, s, start)
	s.engine.Questions()
	s.none(t, atNs(start+second, exitEv(catKey)))
	s.asks(t, aboutPipes())
}

// settled returns a sensor whose shell was looked at until the steady pace,
// and the time of the last look.
func settled(t *testing.T) (sensor, uint64) {
	t.Helper()
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	now := start
	for _, gap := range firstGaps {
		halfway(t, s, now)
		s.asks(t, later(now+gap))
		now += gap
		s.none(t, calledBack(now))
	}
	halfway(t, s, now)
	s.asks(t, later(steady(now)))
	return s, now
}

func TestAShellThatStartsAProcessIsLookedAtSoonerButNotAtOnce(t *testing.T) {
	s, last := settled(t)
	s.none(t, atNs(last+second, forkEv(kidKey, shKey, piped)))
	s.asks(t, later(beat(last+forkGap, forkGap)))
	// Another one changes nothing.
	s.none(t, atNs(last+2*second, forkEv(grdKey, shKey, piped)))
	s.asks(t)
	s.none(t, calledBack(beat(last+forkGap, forkGap)))
	s.asks(t, aboutPipes())
}

func TestAForkLongAfterTheLastLookWaitsForTheNextBeat(t *testing.T) {
	s, last := settled(t)
	forked := last + forkGap + second
	due := beat(forked, forkGap)
	if due == forked {
		t.Fatal("test bug: the fork falls on a beat")
	}
	s.none(t, atNs(forked, forkEv(kidKey, shKey, piped)))
	s.asks(t, later(due))
	s.none(t, calledBack(due))
	s.asks(t, aboutPipes())
}

func TestTheDescriptorsOfAChildAreThoseItsCreatorHasNow(t *testing.T) {
	s, last := settled(t)
	moved := [3]domain.Descriptor{pipeAt(300, forReading), pipeAt(301, forWriting), pipeAt(301, forWriting)}
	due := beat(last+forkGap, forkGap)
	s.none(t, atNs(last+forkGap, forkEv(kidKey, shKey, moved)))
	s.asks(t, later(due))
	s.none(t, calledBack(due))
	s.asks(t, domain.Question{Files: []domain.FileID{moved[0].File, moved[1].File}})
}

func TestWhatStopsTheWatching(t *testing.T) {
	again := key(shKey.PID, shKey.StartNs+1000)
	tests := []struct {
		name    string
		ev      domain.Event
		watched int
	}{
		{name: "exit", ev: exitEv(shKey)},
		{name: "exit of another", ev: exitEv(otherKey), watched: 1},
		{name: "a program that reads no commands", ev: execEv(shKey, initKey, "/usr/bin/sleep", piped)},
		{name: "a shell given its command", ev: snapEv(shKey, initKey, "/bin/ls", piped)},
		{name: "another shell in the same process", ev: execEv(shKey, initKey, "/bin/sh", piped), watched: 1},
		{name: "pid reused by an execution", ev: execEv(again, initKey, "/usr/bin/sleep", piped)},
		{name: "pid reused by a shell", ev: execEv(again, initKey, "/bin/sh", piped), watched: 1},
		{name: "pid reused by a snapshot", ev: snapEv(again, initKey, "/usr/bin/sleep", piped)},
		{name: "pid reused by a fork", ev: forkEv(again, initKey, quiet)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			s.none(t, shellEv(start, shKey))
			if got := s.engine.Watched(); got != 1 {
				t.Fatalf("Watched() = %d, want 1", got)
			}
			s.none(t, atNs(start, tt.ev))
			if got := s.engine.Watched(); got != tt.watched {
				t.Errorf("Watched() = %d, want %d", got, tt.watched)
			}
			if len(s.engine.watchedPIDs) != tt.watched || s.engine.watch.Len() != tt.watched {
				t.Errorf("watchedPIDs %v and a list of %d left", s.engine.watchedPIDs, s.engine.watch.Len())
			}
		})
	}
}

// otherShell returns the execution of a shell between pipes of its own.
func otherShell(ns uint64, k domain.ProcKey, ino uint64) domain.Event {
	return atNs(ns, execEv(k, initKey, "/bin/sh",
		[3]domain.Descriptor{pipeAt(ino, forReading), pipeAt(ino+1, forWriting), pipeAt(ino+1, forWriting)}))
}

func TestTheOldestSuspectIsGivenUpWhenThereIsNoRoom(t *testing.T) {
	s := newSensor(Options{MaxSuspects: 2})
	s.none(t, shellEv(start, shKey), otherShell(start, kidKey, 400), otherShell(start, grdKey, 500))
	if s.engine.Watched() != 2 {
		t.Errorf("Watched() = %d, want 2", s.engine.Watched())
	}
	first := s.question(t)
	// The inquiry about the one given up ends, and the next is about the others.
	s.none(t, answer(start, first))
	s.asks(t, later(start+lookGap))
	s.none(t, calledBack(start+lookGap))
	q := s.question(t)
	want := []domain.FileID{pipeAt(400, 0).File, pipeAt(401, 0).File, pipeAt(500, 0).File, pipeAt(501, 0).File}
	if !slices.Equal(q.Files, want) {
		t.Errorf("files asked = %v, want %v", q.Files, want)
	}
	if got := s.engine.Stats().Unwatched; got != 1 {
		t.Errorf("Unwatched = %d, want 1", got)
	}
}

func TestOptionsBoundTheSuspects(t *testing.T) {
	for _, n := range []int{0, -1} {
		if got := New(ignorant{}, Options{MaxSuspects: n}).maxSuspects; got != defaultMaxSuspects {
			t.Errorf("bound for %d = %d", n, got)
		}
	}
}

func TestAnAnswerThatNeverComesIsGivenUp(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	s.asks(t, aboutPipes())
	s.none(t, atNs(start+answerWait-1, exitEv(catKey)))
	s.asks(t)
	s.check(t, Stats{Asked: 1}, 0)

	s.none(t, atNs(start+answerWait, exitEv(catKey)))
	s.asks(t, aboutPipes())
	s.check(t, Stats{Asked: 2, Unanswered: 1}, 0)
}

func TestACallThatWasLostIsAskedForAgain(t *testing.T) {
	s, last := settled(t)
	due := steady(last)
	// A fork before the time brings the look forward; the call for the old
	// time is still out, and a second one is asked for.
	s.none(t, atNs(last+second, forkEv(kidKey, shKey, piped)))
	s.asks(t, later(beat(last+forkGap, forkGap)))
	// Neither call comes: the next event after the time looks all the same.
	s.none(t, atNs(due+answerWait, exitEv(catKey)))
	s.asks(t, aboutPipes())
}

func TestAnAnswerNobodyWaitsForIsReadAsOneAboutTheSuspectsItNames(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	s.asks(t, aboutPipes())
	s.none(t, answer(start, aboutPipes()))
	s.engine.Questions()

	// An answer about files of no suspect is left alone.
	s.none(t, answer(start+1, domain.Question{Files: []domain.FileID{fifo}}), answer(start+1, aboutProcs(relayKey)))
	s.asks(t)

	s.none(t, answer(start+2, aboutPipes(), pipeHolders(relayKey, relayKey)...))
	s.asks(t, aboutProcs(relayKey))
	if a := s.one(t, answer(start+2, aboutProcs(relayKey), relayHeld(relayKey)...)); a.Rule != RelayedShell {
		t.Errorf("alert = %+v", a)
	}
}

// trustedRelay returns the execution of a relay that runs the given file, in
// the control group of the prelude.
func trustedRelay(k domain.ProcKey, file domain.FileID) domain.Event {
	return atNs(start, running(execEv(k, initKey, "/usr/bin/tool", [3]domain.Descriptor{}), file))
}

// relayException returns the exceptions that cover the tool as a relay.
func relayException(t *testing.T) *Exceptions {
	t.Helper()
	return exceptionSet(t, covering(func(ex *Exception) { ex.Rule, ex.Cgroup = RelayedShell, groupPath }))
}

// theGroup is the event that names the control group of the prelude.
var theGroup = domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 7, Path: groupPath, Existing: true}}

func TestAnExceptedRelayRaisesNothing(t *testing.T) {
	x := relayException(t)
	s := newSensor(Options{Exceptions: x})
	s.none(t, theGroup, trustedRelay(relayKey, toolFile))
	if got := relayed(t, s); len(got) != 0 {
		t.Fatalf("alerts = %+v, want none", got)
	}
	s.check(t, Stats{Excepted: 1, Asked: 2}, 0)
	if got, want := x.Hits(), []Hit{{ID: "tool", Count: 1}}; !slices.Equal(got, want) {
		t.Errorf("Hits() = %v, want %v", got, want)
	}
	// It was found, though not reported: no hurry to look again.
	s.asks(t, later(steady(start+2)))
}

func TestAnExceptionOfAnotherRuleDoesNotCoverARelay(t *testing.T) {
	s := newSensor(Options{Exceptions: toolInContainer(t)})
	s.none(t, theGroup, trustedRelay(relayKey, toolFile))
	if got := relayed(t, s); len(got) != 1 {
		t.Fatalf("alerts = %+v, want one", got)
	}
}

func TestExceptingEitherOfTwoRelaysIsEnoughToSilenceThem(t *testing.T) {
	tests := []struct {
		name          string
		input, output domain.FileID
		hits          uint64
	}{
		{name: "the one on the input", input: toolFile, output: otherFile, hits: 1},
		{name: "the one on the output", input: otherFile, output: toolFile, hits: 1},
		{name: "both", input: toolFile, output: toolFile, hits: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := relayException(t)
			s := newSensor(Options{Exceptions: x})
			s.none(t, theGroup, trustedRelay(relayKey, tt.input), trustedRelay(secondKey, tt.output), shellEv(start, shKey))
			s.asks(t, aboutPipes())
			s.none(t, answer(start, aboutPipes(), pipeHolders(relayKey, secondKey)...))
			s.asks(t, aboutProcs(relayKey, secondKey))
			s.none(t, answer(start, aboutProcs(relayKey, secondKey),
				held(relayKey, 1, pipeAt(100, forWriting)), held(relayKey, 3, netAt(900, tcpFD())),
				held(secondKey, 0, pipeAt(101, forReading)), held(secondKey, 3, netAt(901, tcpFD())),
			))
			s.check(t, Stats{Excepted: 1, Asked: 2}, 0)
			if got := x.Hits()[0].Count; got != tt.hits {
				t.Errorf("hits = %d, want %d", got, tt.hits)
			}
		})
	}
}

func TestTheSameStreamGivesTheSameAlertsAndQuestions(t *testing.T) {
	stream := []domain.Event{
		relayEv(),
		shellEv(start, shKey),
		otherShell(start, kidKey, 400),
		otherShell(start, grdKey, 500),
		answer(start+1, aboutPipes(), pipeHolders(relayKey, relayKey)...),
		answer(start+2, aboutProcs(relayKey), relayHeld(relayKey)...),
		calledBack(start + lookGap),
		answer(start+lookGap, domain.Question{Files: []domain.FileID{pipeAt(400, 0).File, pipeAt(500, 0).File}},
			held(relayKey, 5, pipeAt(400, forWriting)), held(relayKey, 6, pipeAt(401, forReading)),
			held(secondKey, 5, pipeAt(500, forWriting)), held(secondKey, 6, pipeAt(501, forReading))),
		answer(start+lookGap, aboutProcs(relayKey, secondKey), relayHeld(relayKey)...),
		calledBack(steady(start)),
		atNs(steady(start)+second, exitEv(shKey)),
	}
	play := func() (alerts []Alert, questions []domain.Question, stats Stats) {
		s := newSensor(Options{})
		for _, ev := range stream {
			alerts = append(alerts, s.apply(ev)...)
			questions = append(questions, s.engine.Questions()...)
		}
		return alerts, questions, s.engine.Stats()
	}
	alerts, questions, stats := play()
	for range 20 {
		a, q, st := play()
		if !reflect.DeepEqual(alerts, a) || !reflect.DeepEqual(questions, q) || stats != st {
			t.Fatalf("two runs differ: %+v %+v %+v\nand %+v %+v %+v", alerts, questions, stats, a, q, st)
		}
	}
	if len(alerts) == 0 || len(questions) < 4 {
		t.Fatalf("test bug: %d alerts and %d questions are not worth comparing", len(alerts), len(questions))
	}
}

func TestARelayedShellBelowAnIncidentEscalatesIt(t *testing.T) {
	s := newSensor(Options{})
	first := s.one(t, atNs(start, execEv(relayKey, initKey, "/usr/bin/nc", netOut)))
	if first.Rule != DirectShell || first.Severity != SeverityLow {
		t.Fatalf("first alert = %+v", first)
	}
	s.none(t,
		atNs(start, forkEv(shKey, relayKey, quiet)),
		atNs(start, execEv(shKey, relayKey, "/bin/bash", piped)),
	)
	s.asks(t, aboutPipes())
	s.none(t, answer(start, aboutPipes(), pipeHolders(relayKey, relayKey)...))
	s.asks(t, aboutProcs(relayKey))
	got := s.one(t, answer(start, aboutProcs(relayKey), relayHeld(relayKey)...))
	if got.Incident != 1 || got.Change != Escalated || got.Severity != SeverityHigh || got.Root != relayKey ||
		got.Signals != 2 || !slices.Equal(got.Rules, []Rule{DirectShell, RelayedShell}) {
		t.Errorf("alert = %+v, want incident 1 escalated with both rules", got)
	}
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 1, Asked: 2}, 1)
}

// lookAgain delivers the call asked for at a time and answers the inquiry that
// opens with one relay at the other end of both pipes. It returns what the last
// answer raised.
func lookAgain(t *testing.T, s sensor, now uint64) []Alert {
	t.Helper()
	s.none(t, calledBack(now))
	s.asks(t, aboutPipes())
	s.none(t, answer(now, aboutPipes(), pipeHolders(relayKey, relayKey)...))
	s.asks(t, aboutProcs(relayKey))
	return s.apply(answer(now, aboutProcs(relayKey), relayHeld(relayKey)...))
}

// relayedOnce returns a sensor whose shell was found relayed once, with the
// relay running the given file, and the time of the next look.
func relayedOnce(t *testing.T, x *Exceptions, file domain.FileID, alerts int) (sensor, uint64) {
	t.Helper()
	s := newSensor(Options{Exceptions: x})
	s.none(t, theGroup, trustedRelay(relayKey, file))
	if got := relayed(t, s); len(got) != alerts {
		t.Fatalf("alerts = %+v, want %d", got, alerts)
	}
	next := steady(start + 2)
	s.asks(t, later(next))
	return s, next
}

func TestWhatIsFoundAgainUnchangedIsNotCountedAgain(t *testing.T) {
	tests := []struct {
		name   string
		file   domain.FileID
		alerts int
		want   Stats
		hits   uint64
	}{
		{name: "an alert", file: otherFile, alerts: 1, want: Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 6}},
		{name: "an excepted finding", file: toolFile, want: Stats{Excepted: 1, Asked: 6}, hits: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := relayException(t)
			s, now := relayedOnce(t, x, tt.file, tt.alerts)
			for range 2 {
				if got := lookAgain(t, s, now); len(got) != 0 {
					t.Fatalf("alerts on a later look = %+v", got)
				}
				now = steady(now)
				s.asks(t, later(now))
			}
			s.check(t, tt.want, tt.alerts)
			if got := x.Hits()[0].Count; got != tt.hits {
				t.Errorf("hits = %d, want %d", got, tt.hits)
			}
		})
	}
}

func TestWhatIsFoundAgainAfterItWasGoneCountsAgain(t *testing.T) {
	tests := []struct {
		name   string
		file   domain.FileID
		alerts int
		want   Stats
		hits   uint64
	}{
		{name: "an alert", file: otherFile, alerts: 1, want: Stats{Signals: 2, Alerts: 1, Opened: 1, Asked: 5}},
		{name: "an excepted finding", file: toolFile, want: Stats{Excepted: 2, Asked: 5}, hits: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := relayException(t)
			s, now := relayedOnce(t, x, tt.file, tt.alerts)
			// Nobody is at the other end any more.
			s.none(t, calledBack(now))
			s.asks(t, aboutPipes())
			s.none(t, answer(now, aboutPipes()))
			now += firstGaps[1]
			s.asks(t, later(now))
			// The same incident already said it: it is counted, not alerted.
			if got := lookAgain(t, s, now); len(got) != 0 {
				t.Fatalf("alerts = %+v", got)
			}
			s.check(t, tt.want, tt.alerts)
			if got := x.Hits()[0].Count; got != tt.hits {
				t.Errorf("hits = %d, want %d", got, tt.hits)
			}
		})
	}
}

func TestARelayThatRunsAnotherProgramIsAnotherRelay(t *testing.T) {
	x := relayException(t)
	s, now := relayedOnce(t, x, toolFile, 0)

	// The same program again is the same relay.
	s.none(t, atNs(now-1, trustedRelay(relayKey, toolFile)))
	s.asks(t)
	if got := lookAgain(t, s, now); len(got) != 0 {
		t.Fatalf("alerts = %+v", got)
	}
	s.check(t, Stats{Excepted: 1, Asked: 4}, 0)
	now = steady(now)
	s.asks(t, later(now))

	// Another one is not covered, and is news.
	s.none(t, atNs(now-1, running(execEv(relayKey, initKey, "/usr/bin/nc", [3]domain.Descriptor{}), otherFile)))
	if got := lookAgain(t, s, now); len(got) != 1 || got[0].Relays[0].Comm != "nc" {
		t.Fatalf("alerts = %+v, want one about the new program", got)
	}
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Excepted: 1, Asked: 6}, 1)
	if got := x.Hits()[0].Count; got != 1 {
		t.Errorf("hits = %d, want 1", got)
	}
}

func TestAnotherShellOfTheSameRelayOpensItsOwnIncident(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, relayEv())
	if got := relayed(t, s); len(got) != 1 {
		t.Fatalf("alerts = %+v, want one", got)
	}
	s.engine.Questions()

	// What the relay starts is not under suspicion for having been a relay.
	s.none(t, atNs(start+3, forkEv(grdKey, relayKey, quiet)))
	if _, member := s.engine.members[grdKey]; member {
		t.Error("a child of the relay joined the incident")
	}

	s.none(t, otherShell(start+4, kidKey, 400))
	q := domain.Question{Files: []domain.FileID{pipeAt(400, 0).File, pipeAt(401, 0).File}}
	// The last look has just started: the new shell waits for the gap.
	s.asks(t, later(start+lookGap))
	s.none(t, calledBack(start+lookGap))
	s.asks(t, q)
	s.none(t, answer(start+lookGap, q,
		held(relayKey, 5, pipeAt(400, forWriting)), held(relayKey, 6, pipeAt(401, forReading))))
	s.asks(t, aboutProcs(relayKey))
	got := s.one(t, answer(start+lookGap, aboutProcs(relayKey),
		held(relayKey, 3, netAt(900, tcpFD())),
		held(relayKey, 5, pipeAt(400, forWriting)), held(relayKey, 6, pipeAt(401, forReading))))
	if got.Incident != 2 || got.Change != Opened || got.Root != kidKey || got.Signals != 1 {
		t.Errorf("alert = %+v, want incident 2 opened by the second shell", got)
	}
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 2, Asked: 4}, 2)
}

func TestAForkDuringAnInquiryBringsTheNextLookForward(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	s.asks(t, aboutPipes())
	s.none(t, atNs(start+1, forkEv(kidKey, shKey, piped)))
	s.none(t, answer(start+2, aboutPipes(), pipeHolders(relayKey, relayKey)...))
	s.asks(t, aboutProcs(relayKey))
	s.one(t, answer(start+3, aboutProcs(relayKey), relayHeld(relayKey)...))
	// Found, it would be left for a long while had it started nothing.
	s.asks(t, later(beat(start+3+forkGap, forkGap)))
}

func TestAnInquiryWithNothingToAskStillAsksToBeCalledForTheNext(t *testing.T) {
	file := domain.Descriptor{Mode: modeReg}
	s := newSensor(Options{})
	s.none(t, otherShell(start, kidKey, 400))
	s.none(t, answer(start, s.question(t)))
	due := start + firstGaps[0]
	s.asks(t, later(due))
	s.none(t, calledBack(due))
	s.none(t, answer(due, s.question(t)))
	due += firstGaps[1]
	s.asks(t, later(due))

	// Its descriptors are files now, as its child shows.
	s.none(t, atNs(due-second, forkEv(grdKey, kidKey, [3]domain.Descriptor{file, file, file})))
	// Another shell is looked at just before, and is due again after it.
	other := due - lookGap
	s.none(t, shellEv(other, shKey))
	s.none(t, answer(other, s.question(t)))
	// The call that is out comes first: nothing more to ask for yet.
	s.asks(t)

	s.none(t, calledBack(due))
	s.asks(t, later(other+firstGaps[0]))
}

func TestWhatIsFoundAgainAfterItsIncidentWasGivenUpIsNewsAgain(t *testing.T) {
	s := newSensor(Options{MaxIncidents: 1})
	if got := relayed(t, s); len(got) != 1 || got[0].Change != Opened {
		t.Fatalf("alerts = %+v, want one that opens an incident", got)
	}
	next := steady(start + 2)
	s.asks(t, later(next))

	// Another incident takes the only place there is.
	if other := s.one(t, atNs(start+3, shellAt(1))); other.Change != Opened {
		t.Fatalf("change = %v, want an incident opened", other.Change)
	}
	if got := s.engine.Stats().Evicted; got != 1 {
		t.Fatalf("Evicted = %d, want 1", got)
	}

	got := lookAgain(t, s, next)
	if len(got) != 1 || got[0].Rule != RelayedShell || got[0].Change != Opened || got[0].Process.Key != shKey {
		t.Fatalf("alerts on the next look = %+v, want the relayed shell to open an incident again", got)
	}
	s.asks(t, later(steady(next)))
	if got := lookAgain(t, s, steady(next)); len(got) != 0 {
		t.Errorf("alerts on the look after that = %+v, want none", got)
	}
}

// quietLooks takes the shell that was just described through its first looks,
// with nobody at the other end of anything. It returns the time of the last.
func quietLooks(t *testing.T, s sensor, from uint64) uint64 {
	t.Helper()
	now := from
	s.none(t, answer(now, s.question(t)))
	for _, gap := range firstGaps {
		s.engine.Questions()
		now += gap
		s.none(t, calledBack(now))
		s.none(t, answer(now, s.question(t)))
	}
	s.engine.Questions()
	return now
}

// bothFiles are the files of the shell between the two pipes and of the one
// between the pipes 400 and 401.
func bothFiles() domain.Question {
	return domain.Question{Files: []domain.FileID{inPipe, outPipe, pipeAt(400, 0).File, pipeAt(401, 0).File}}
}

// twoSettled returns a sensor with two shells first looked at at different
// times, both at the steady pace, and the beat they are due on.
func twoSettled(t *testing.T) (sensor, uint64) {
	t.Helper()
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	first := quietLooks(t, s, start)
	s.none(t, otherShell(start+10*second, kidKey, 400))
	second := quietLooks(t, s, start+10*second)
	if first == second || steady(first) != steady(second) {
		t.Fatalf("test bug: looks at %d and %d do not share a beat", first, second)
	}
	return s, steady(first)
}

func TestShellsFirstLookedAtAtDifferentTimesShareOneQuestionOnTheBeat(t *testing.T) {
	s, due := twoSettled(t)
	s.none(t, atNs(due-1, exitEv(catKey)))
	s.asks(t)
	s.none(t, calledBack(due))
	s.asks(t, bothFiles())
}

func TestTheSteadyBeatIsBetweenHalfAndOneAndAHalfGapsAway(t *testing.T) {
	const base, half = 10 * steadyGap, steadyGap / 2
	tests := []struct {
		name      string
		now, want uint64
	}{
		{name: "on a beat", now: base, want: base + steadyGap},
		{name: "just before one", now: base - 1, want: base + steadyGap},
		{name: "just after one", now: base + 1, want: base + steadyGap},
		{name: "half a gap before one, the nearest it gets", now: base - half, want: base},
		{name: "just less than half before one, the farthest", now: base - half + 1, want: base + steadyGap},
		{name: "just more than half before one", now: base - half - 1, want: base},
		{name: "boot", now: 0, want: steadyGap},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := steady(tt.now)
			if got != tt.want {
				t.Errorf("steady(%d) = %d, want %d", tt.now, got, tt.want)
			}
			if away := got - tt.now; away < half || away >= steadyGap+half {
				t.Errorf("%d away, want between %d and %d", away, half, steadyGap+half)
			}
		})
	}
}

func TestAShellThatShowsUpRightAfterALookWaitsForTheGap(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	s.none(t, answer(start+1, s.question(t)))
	s.asks(t, later(start+1+firstGaps[0]))

	s.none(t, otherShell(start+lookGap/4, kidKey, 400))
	s.asks(t, later(start+lookGap))
	s.none(t, atNs(start+lookGap-1, exitEv(catKey)))
	s.asks(t)
	s.none(t, calledBack(start+lookGap))
	s.asks(t, domain.Question{Files: []domain.FileID{pipeAt(400, 0).File, pipeAt(401, 0).File}})
}

func TestShellsThatShowUpInsideOneGapAreAskedAboutTogether(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, shellEv(start, shKey))
	s.none(t, answer(start+1, s.question(t)))
	s.engine.Questions()

	var want domain.Question
	for i, k := range []domain.ProcKey{kidKey, grdKey, otherKey} {
		ino := uint64(400 + 100*i)
		s.none(t, otherShell(start+uint64(i+1)*lookGap/4, k, ino))
		want.Files = append(want.Files, pipeAt(ino, 0).File, pipeAt(ino+1, 0).File)
	}
	// One call serves the three.
	s.asks(t, later(start+lookGap))
	s.none(t, calledBack(start+lookGap))
	s.asks(t, want)
}

func TestTheFirstLookEverIsNotDelayed(t *testing.T) {
	for _, boot := range []uint64{0, 1, lookGap / 2} {
		s := newSensor(Options{})
		s.none(t, shellEv(boot, shKey))
		s.asks(t, aboutPipes())
	}
}

func TestBusyShellsThatForkAtDifferentTimesAreLookedAtTogether(t *testing.T) {
	s, due := twoSettled(t)
	s.none(t, calledBack(due))
	s.none(t, answer(due, s.question(t)))
	s.asks(t, later(steady(due)))

	one, two := due+forkGap+second, due+forkGap+4*second
	together := beat(one, forkGap)
	if together != beat(two, forkGap) || together >= steady(due) {
		t.Fatal("test bug: the forks do not share a beat of their own")
	}
	s.none(t, atNs(one, forkEv(grdKey, shKey, piped)))
	s.asks(t, later(together))
	child := otherShell(0, kidKey, 400).Exec.Stdio
	s.none(t, atNs(two, forkEv(otherKey, kidKey, child)))
	s.asks(t)
	s.none(t, calledBack(together))
	s.asks(t, bothFiles())
}

// linkedEv returns the execution, between the two pipes, of the path filename
// that reached a file called image, with these arguments.
func linkedEv(filename, image string, args ...string) domain.Event {
	ev := atNs(start, imageEv(shKey, initKey, filename, image, piped))
	ev.Exec.Args = args
	return ev
}

func TestAShellReachedThroughALinkIsAskedAboutAndRaisesAnAlert(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, relayEv(), linkedEv("/tmp/worker", "sh", "worker", "-i"))
	s.asks(t, aboutPipes())
	s.none(t, answer(start+1, aboutPipes(), pipeHolders(relayKey, relayKey)...))
	s.asks(t, aboutProcs(relayKey))
	got := s.one(t, answer(start+2, aboutProcs(relayKey), relayHeld(relayKey)...))
	if got.Rule != RelayedShell || got.Severity != SeverityHigh || got.ExeName != "sh" || got.Filename != "/tmp/worker" {
		t.Errorf("alert = %+v, want R2 high about the link to sh", got)
	}
	if want := "from standard input: sh"; !strings.HasSuffix(got.Reasons[len(got.Reasons)-1], want) {
		t.Errorf("reasons = %q, want the last to end in %q", got.Reasons, want)
	}
}

func TestTheArgumentsAreReadAsTheImageReadsThem(t *testing.T) {
	tests := []struct {
		name, filename, image string
		args                  []string
		asked                 bool
	}{
		{name: "a link to a shell", filename: "/tmp/worker", image: "sh", args: []string{"worker", "-i"}, asked: true},
		{name: "a copy under another name", filename: "/tmp/worker", image: "worker", args: []string{"worker", "-i"}},
		// To bash -r is the restricted shell, which reads its commands as any
		// other; to php it would carry the program.
		{name: "bash called php", filename: "/tmp/php", image: "bash", args: []string{"php", "-r"}, asked: true},
		// And what follows it is a script for bash to open.
		{name: "bash called php with a script", filename: "/tmp/php", image: "bash", args: []string{"php", "-r", "x"}},
		{name: "a script", filename: "/tmp/job", image: "bash", args: []string{"/bin/bash", "/tmp/job"}},
		{name: "a busybox shell behind a link", filename: "/bin/sh", image: "busybox", args: []string{"sh"}, asked: true},
		{name: "another busybox applet", filename: "/bin/cat", image: "busybox", args: []string{"cat"}},
		{name: "a busybox applet given the word sh", filename: "/bin/grep", image: "busybox", args: []string{"grep", "sh"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			s.none(t, linkedEv(tt.filename, tt.image, tt.args...))
			var want []domain.Question
			if tt.asked {
				want = []domain.Question{aboutPipes()}
			}
			s.asks(t, want...)
		})
	}
}
