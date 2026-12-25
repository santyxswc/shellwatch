/*
 * @file inquiry.go
 * @brief Keeps the processes worth asking about, decides when to ask the kernel who holds the other end of
 *        their descriptors, and reads the answers.
 * @author Santiago Caicedo
 */

package detect

import (
	"container/list"
	"slices"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// When a suspect is looked at. Times are readings of the boot clock taken from
// the events, never from a clock of the engine, so a recording replays to the
// same questions.
//
// A relay often connects a moment after the shell starts: the three programs
// of a pipeline are started together. So a suspect is looked at when it shows
// up, twice more shortly after, and then seldom. A suspect that creates a
// process is doing something, which is a reason to look sooner, but not on
// every command of every terminal of the machine.
//
// A look is a walk of every table of open files of the machine, and more than
// one. So the looks that can wait are put on a beat that all suspects share,
// where one walk serves them all, and no look starts too soon after the one
// before: what the looks cost is bounded here, whatever the machine does.
const (
	// steadyGap is the beat of the looks at suspects that have been looked
	// at a few times already: each is looked at on the first beat that is at
	// least half of it away.
	steadyGap = uint64(60 * time.Second)
	// forkGap is the beat of the looks at suspects that keep creating
	// processes, and the shortest time between two such looks at one of
	// them.
	forkGap = uint64(5 * time.Second)
	// lookGap is the shortest time between the starts of two looks.
	lookGap = uint64(200 * time.Millisecond)
	// answerWait is how long the answer to a question is waited for before
	// the inquiry is given up.
	answerWait = uint64(10 * time.Second)
	// never is a time that does not come.
	never = ^uint64(0)
)

// firstGaps are the times between the first looks at a suspect.
var firstGaps = [...]uint64{uint64(300 * time.Millisecond), uint64(2 * time.Second)}

// beat returns the first instant of a grid with the given step that is not
// before t.
func beat(t, step uint64) uint64 {
	return (t + step - 1) / step * step
}

// steady returns when a suspect that was looked at now is looked at again
// once nothing more is expected of it soon.
func steady(now uint64) uint64 {
	return beat(now+steadyGap/2, steadyGap)
}

// Bounds of one inquiry.
const (
	// maxAbout is the number of suspects one inquiry looks at.
	maxAbout = 256
	// maxNamed is the number of files, and of processes, one question names.
	maxNamed = 1024
	// maxRounds is the number of questions one inquiry asks. Knowing where
	// both sides of a process lead takes four: who holds the other ends,
	// what those hold, who holds the other end of that, and what they hold.
	maxRounds = 6
)

// suspect is a process that reads what it runs from a passage: a shell that
// someone else may be driving.
type suspect struct {
	proc    domain.Process
	program string
	// copied says that it does not have the name of a shell, and that program
	// is the one whose size it has.
	copied bool
	// due is the time from which the suspect is to be looked at, last the
	// time it was looked at, and looks how many times it was.
	due   uint64
	last  uint64
	looks int
	// forked is the last time the suspect created a process.
	forked uint64
	// known is where its two sides led the last time it was looked at, and
	// excepted whether an exception covered that. What is found again
	// unchanged is not news: it is neither reported nor counted a second
	// time.
	known    []reached
	excepted bool
	// located says that a connection with a remote end was among what was
	// found. A relay may be seen between creating its socket and connecting
	// it, and an alert that does not say where to is worth completing.
	located bool
	// order is the place of the suspect among all of them, the oldest first.
	order *list.Element
}

// reached is one process that a side of a suspect led to, with the program it
// was running: a process that runs another program is another relay.
type reached struct {
	proc    domain.ProcKey
	exe     domain.FileID
	in, out bool
}

// inquiry is a group of suspects being asked about. Only one is open at a
// time: the answers come one after another in the stream of events.
type inquiry struct {
	about   []domain.ProcKey
	sight   *sight
	started uint64
	rounds  int
}

// consider decides whether a process that was just described, by an execution
// or at startup, is a suspect. A process that was one and no longer is, since
// it runs something else now, is let go. copied says that the process has
// another name, and that program is the shell whose size it has.
func (e *Engine) consider(p *domain.Process, program string, args []string, copied bool, now uint64) {
	if !reader(p, program, args) {
		e.unwatch(p.Key)
		return
	}
	if s := e.suspects[p.Key]; s != nil {
		// A new program in the same process: it is looked at afresh.
		s.proc, s.program, s.copied, s.due, s.looks, s.known, s.excepted, s.located = *p, program, copied, now, 0, nil, false, false
		e.sooner(now)
		return
	}
	for len(e.suspects) >= e.maxSuspects {
		e.unwatch(e.watch.Front().Value.(domain.ProcKey))
		e.stats.Unwatched++
	}
	s := &suspect{proc: *p, program: program, copied: copied, due: now}
	s.order = e.watch.PushBack(p.Key)
	e.suspects[p.Key] = s
	e.watchedPIDs[p.Key.PID] = p.Key
	e.sooner(now)
}

// unwatch forgets a suspect.
func (e *Engine) unwatch(key domain.ProcKey) {
	s := e.suspects[key]
	if s == nil {
		return
	}
	e.watch.Remove(s.order)
	delete(e.suspects, key)
	if e.watchedPIDs[key.PID] == key {
		delete(e.watchedPIDs, key.PID)
	}
}

// spawned notes that a suspect created a process. The child is a copy of it,
// so its descriptors are those the suspect has now, whatever it did to them
// since it started. And a shell that starts something is being used: it is
// looked at sooner than it would have been.
func (e *Engine) spawned(child *domain.Process, now uint64) {
	s := e.suspects[child.Parent]
	if s == nil {
		return
	}
	s.proc.Stdio = child.Stdio
	s.forked = now
	if soon := beat(max(s.last+forkGap, now), forkGap); soon < s.due {
		s.due = soon
		e.sooner(soon)
	}
}

// sooner notes that some suspect is due at a time.
func (e *Engine) sooner(at uint64) {
	e.nextDue = min(e.nextDue, at)
}

// look opens an inquiry about the suspects that are due, when none is open,
// and makes sure the engine is called back when the next one is.
//
// An answer that never comes is noticed at the first event after the wait,
// whatever the event is: the engine has no clock of its own.
func (e *Engine) look(now uint64) {
	if e.inquiry != nil {
		if now < e.inquiry.started+answerWait {
			return
		}
		// The answer never came. The suspects are looked at again now.
		for _, key := range e.inquiry.about {
			if s := e.suspects[key]; s != nil {
				s.due = now
			}
		}
		e.inquiry, e.nextDue = nil, now
		e.stats.Unanswered++
	}
	if now >= e.nextDue && e.looked && now < e.lastLook+lookGap {
		// Too soon after the last look: whoever is due waits for the rest
		// of the gap, and is looked at together with whoever is due by then.
		e.nextDue = e.lastLook + lookGap
	}
	if now >= e.nextDue {
		var about []domain.ProcKey
		next := never
		for el := e.watch.Front(); el != nil; el = el.Next() {
			s := e.suspects[el.Value.(domain.ProcKey)]
			switch {
			case s.due > now:
				next = min(next, s.due)
			case len(about) < maxAbout:
				about = append(about, s.proc.Key)
			default:
				// More are due than one inquiry takes: the rest go next.
				next = now
			}
		}
		e.nextDue = next
		if len(about) > 0 {
			e.inquiry = &inquiry{about: about, sight: newSight(), started: now}
			e.looked, e.lastLook = true, now
			// Nothing is known yet, so nothing can be found: this asks the
			// first question, or closes the inquiry when no suspect has
			// anything to ask about any more.
			e.advance(domain.Event{BootNs: now})
			if e.inquiry != nil {
				return
			}
		}
	}
	e.callBack(now)
}

// callBack asks to be called when the next suspect is due. An answer to a
// question about nothing is an event like any other, and every event makes the
// engine look.
func (e *Engine) callBack(now uint64) {
	if e.nextDue == never {
		return
	}
	// A call that should have come long ago was lost.
	if e.calledAt != 0 && now > e.calledAt+answerWait {
		e.calledAt = 0
	}
	if e.calledAt != 0 && e.calledAt <= e.nextDue {
		return
	}
	e.calledAt = max(e.nextDue, 1)
	e.questions = append(e.questions, domain.Question{NotBefore: e.calledAt})
}

// answered takes an answer from the kernel and goes on with the inquiry it
// belongs to.
func (e *Engine) answered(ev domain.Event) []Alert {
	h := ev.Holdings
	if len(h.Files) == 0 && len(h.Procs) == 0 {
		// The call that was asked for.
		e.calledAt = 0
		return nil
	}
	if e.inquiry == nil {
		// An answer nobody is waiting for: a recording made by an engine
		// that asked at other times. It is read as an inquiry about the
		// suspects it speaks of.
		var about []domain.ProcKey
		for el := e.watch.Front(); el != nil && len(about) < maxAbout; el = el.Next() {
			s := e.suspects[el.Value.(domain.ProcKey)]
			if slices.ContainsFunc(s.proc.Stdio[:], func(d domain.Descriptor) bool { return passage(d) && slices.Contains(h.Files, d.File) }) {
				about = append(about, s.proc.Key)
			}
		}
		if len(about) == 0 {
			return nil
		}
		e.inquiry = &inquiry{about: about, sight: newSight(), started: ev.BootNs}
	}
	e.inquiry.sight.add(h)
	return e.advance(ev)
}

// advance asks what is still missing to know where the suspects of the open
// inquiry lead, or closes it when nothing is.
func (e *Engine) advance(ev domain.Event) []Alert {
	inq := e.inquiry
	var q domain.Question
	for _, key := range inq.about {
		s := e.suspects[key]
		if s == nil {
			continue
		}
		files, procs := inq.sight.wants(&s.proc)
		for _, f := range files {
			if len(q.Files) < maxNamed && !slices.Contains(q.Files, f) {
				q.Files = append(q.Files, f)
			}
		}
		for _, p := range procs {
			if len(q.Procs) < maxNamed && !slices.Contains(q.Procs, p) {
				q.Procs = append(q.Procs, p)
			}
		}
	}
	if (len(q.Files) > 0 || len(q.Procs) > 0) && inq.rounds < maxRounds {
		inq.rounds++
		e.stats.Asked++
		e.questions = append(e.questions, q)
		return nil
	}
	return e.conclude(ev)
}

// conclude judges every suspect of the open inquiry by what was learned,
// decides when each is looked at again, and closes the inquiry.
func (e *Engine) conclude(ev domain.Event) []Alert {
	inq, now := e.inquiry, ev.BootNs
	e.inquiry = nil
	var alerts []Alert
	for _, key := range inq.about {
		s := e.suspects[key]
		if s == nil {
			continue
		}
		f, found := e.judge(s, inq.sight)
		s.last = now
		s.looks++
		if f.rule != "" && !s.located {
			// Found before it was connected: the first looks begin again.
			s.looks = 1
		}
		s.due = steady(now)
		if (!found || !s.excepted && !s.located) && s.looks <= len(firstGaps) {
			s.due = now + firstGaps[s.looks-1]
		}
		if s.forked >= inq.started {
			// It created a process while it was being asked about: what
			// was learned may be about descriptors it no longer has.
			s.due = min(s.due, beat(now+forkGap, forkGap))
		}
		e.sooner(s.due)
		if f.rule != "" {
			alerts = append(alerts, e.raise(ev, &s.proc, f, e.procs.Lineage(key))...)
		}
	}
	return alerts
}

// judge checks R2 on a suspect with what an inquiry learned. found says
// whether both sides lead to the network, which is true also when an exception
// covers it and when it was already known; the finding is empty unless there
// is something to report.
func (e *Engine) judge(s *suspect, seen *sight) (f finding, found bool) {
	in, out := seen.relays(&s.proc, input), seen.relays(&s.proc, output)
	if len(in) == 0 || len(out) == 0 {
		s.known, s.located = nil, false
		return finding{}, false
	}
	lines := make(map[domain.ProcKey][]proctable.Entry)
	var now []reached
	note := func(list []relay, sd side) {
		for _, r := range list {
			if _, seen := lines[r.proc]; !seen {
				lines[r.proc] = e.procs.Lineage(r.proc)
			}
			i := slices.IndexFunc(now, func(have reached) bool { return have.proc == r.proc })
			if i < 0 {
				one := reached{proc: r.proc}
				if line := lines[r.proc]; len(line) > 0 {
					one.exe = line[0].Exe
				}
				now, i = append(now, one), len(now)
			}
			now[i].in, now[i].out = now[i].in || sd == input, now[i].out || sd == output
		}
	}
	note(in, input)
	note(out, output)
	// What was reported stays reported for as long as the engine remembers
	// the incident. When it had to give the incident up, the finding is news
	// again: a bound costs an extra alert, never a missing one. It is also
	// news that what had no remote end has one.
	connected := func(r relay) bool { return peer(r.sock).IsValid() }
	located := slices.ContainsFunc(in, connected) || slices.ContainsFunc(out, connected)
	same := slices.Equal(now, s.known)
	if same && (s.excepted || e.members[s.proc.Key] != nil && (s.located || !located)) {
		return finding{}, true
	}
	s.known, s.excepted, s.located = now, false, located || same && s.located

	// An exception names the program that is trusted to hold the connection.
	// Each relay is asked about once, so that an exception counts once.
	excepted := make(map[domain.ProcKey]bool)
	covered := func(r relay) bool {
		is, asked := excepted[r.proc]
		if !asked {
			if line := lines[r.proc]; len(line) > 0 {
				_, is = e.except.match(RelayedShell, &line[0].Process, line)
			}
			excepted[r.proc] = is
		}
		return is
	}
	in, out = slices.DeleteFunc(in, covered), slices.DeleteFunc(out, covered)
	f, ok := relayedShell(&s.proc, s.program, s.copied, in, out)
	if !ok {
		s.excepted = true
		e.stats.Excepted++
		return finding{}, true
	}
	for i := range f.relays {
		r := &f.relays[i]
		if line := lines[r.Key]; len(line) > 0 {
			r.Comm, r.ExePath, r.ExeLayer = line[0].Comm, line[0].ExePath, line[0].ExeLayer
		}
	}
	return f, true
}

// Questions returns what the engine wants to ask the kernel after the events
// it was given, and forgets it. Whoever feeds the engine passes the questions
// on; their answers come back as events. With nobody to ask, as in a replay,
// they are dropped, and the answers are in the recording.
func (e *Engine) Questions() []domain.Question {
	q := e.questions
	e.questions = nil
	return q
}

// Watched returns the number of suspects.
func (e *Engine) Watched() int {
	return len(e.suspects)
}
