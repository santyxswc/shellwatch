/*
 * @file engine.go
 * @brief Checks the rules on every event and groups what they find into incidents.
 * @author Santiago Caicedo
 */

package detect

import (
	"container/list"
	"slices"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Processes is what the engine asks about a process: the process itself, then
// the one that created it, and so on. It must already know the event that is
// being checked.
type Processes interface {
	Lineage(key domain.ProcKey) []proctable.Entry
}

// Options sets the bounds of an Engine. They exist because what the engine
// remembers is decided by the watched machine, and a machine that is being
// attacked must not be able to make the sensor grow without limit.
type Options struct {
	// MaxIncidents is the number of incidents kept open. Zero means 4096.
	MaxIncidents int
	// MaxMembers is the number of processes tied to open incidents. Zero means
	// 65536.
	MaxMembers int
	// Exceptions is what was declared legitimate. It may be nil.
	Exceptions *Exceptions
}

// Defaults of Options.
const (
	defaultMaxIncidents = 4096
	defaultMaxMembers   = 65536
)

// Stats counts what the engine did, so that what its alerts do not show can be
// reported.
type Stats struct {
	// Signals counts the times a rule fired on something no exception covers,
	// and Alerts the alerts raised. Most signals join an incident that already
	// said the same.
	Signals uint64
	Alerts  uint64
	// Excepted counts the times a rule fired on something an exception
	// covers. Nothing else is done with those.
	Excepted uint64
	// Opened and Closed count incidents. One is closed when the last of its
	// processes exits.
	Opened uint64
	Closed uint64
	// Evicted counts incidents given up to stay within the bounds. What
	// their processes do afterwards opens a new incident.
	Evicted uint64
}

// incident is a group of signals that share a root: the first process a rule
// fired on, and everything it created afterwards.
type incident struct {
	id       uint64
	root     domain.ProcKey
	severity Severity
	rules    []Rule
	signals  uint64
	// members are the processes tied to the incident that are not known to
	// have exited.
	members map[domain.ProcKey]struct{}
	// recent is the place of the incident in the order of last activity.
	recent *list.Element
}

// Engine checks the rules on a stream of events. It is not safe for concurrent
// use: a single goroutine feeds it, after the process table has taken the same
// event.
//
// An alert is raised when an incident is opened, and again only when it gets
// worse: a higher severity or a rule it had not tripped. A reverse shell that
// runs a hundred commands is one alert, and a hundred signals counted in it.
type Engine struct {
	procs        Processes
	except       *Exceptions
	maxIncidents int
	maxMembers   int

	lastID    uint64
	incidents *list.List // of *incident, the most recently active first
	members   map[domain.ProcKey]*incident
	// pids maps a pid to the member that has it. A pid belongs to one process
	// at a time, so when it shows up with another start time the member that
	// had it is over, even if its exit was never seen.
	pids  map[uint32]domain.ProcKey
	stats Stats
}

// New returns an engine that asks procs about processes.
func New(procs Processes, opts Options) *Engine {
	if opts.MaxIncidents <= 0 {
		opts.MaxIncidents = defaultMaxIncidents
	}
	if opts.MaxMembers <= 0 {
		opts.MaxMembers = defaultMaxMembers
	}
	return &Engine{
		procs:        procs,
		except:       opts.Exceptions,
		maxIncidents: opts.MaxIncidents,
		maxMembers:   opts.MaxMembers,
		incidents:    list.New(),
		members:      make(map[domain.ProcKey]*incident),
		pids:         make(map[uint32]domain.ProcKey),
	}
}

// Stats returns the counters accumulated since the engine was made.
func (e *Engine) Stats() Stats {
	return e.stats
}

// Open returns the number of incidents that are open.
func (e *Engine) Open() int {
	return e.incidents.Len()
}

// Apply checks one event and returns the alerts it causes, usually none.
// Events must be given in stream order.
func (e *Engine) Apply(ev domain.Event) []Alert {
	switch {
	case ev.Kind == domain.KindFork && ev.Fork != nil:
		p := &ev.Fork.Process
		e.reused(p.Key)
		e.inherit(p)
		return e.check(ev, p, "")
	case ev.Kind == domain.KindExec && ev.Exec != nil:
		e.reused(ev.Exec.Key)
		return e.check(ev, &ev.Exec.Process, ev.Exec.Filename)
	case ev.Kind == domain.KindSnapshot && ev.Snapshot != nil:
		e.reused(ev.Snapshot.Key)
		return e.check(ev, &ev.Snapshot.Process, ev.Snapshot.ExePath)
	case ev.Kind == domain.KindExit && ev.Exit != nil:
		e.leave(ev.Exit.Proc)
	}
	return nil
}

// reused forgets the member that had the pid of a process, when it is another
// process: its exit was missed.
func (e *Engine) reused(key domain.ProcKey) {
	if old, ok := e.pids[key.PID]; ok && old != key {
		e.leave(old)
	}
}

// inherit ties a new process to the incident of the process that created it.
// What a process under suspicion starts belongs to the same story, whether or
// not a rule fires on it.
func (e *Engine) inherit(p *domain.Process) {
	if p.Key.IsZero() {
		return
	}
	if inc := e.members[p.Parent]; inc != nil {
		e.join(inc, p.Key, false)
	}
}

// leave forgets a process that exited and closes its incident when it was the
// last one in it.
func (e *Engine) leave(key domain.ProcKey) {
	inc := e.members[key]
	if inc == nil {
		return
	}
	e.forget(key)
	delete(inc.members, key)
	if len(inc.members) == 0 {
		e.incidents.Remove(inc.recent)
		e.stats.Closed++
	}
}

// check runs the rules on a process and returns the alert, if what they found
// is news. program is what the event says the process runs; when it says
// nothing, the process table is asked.
func (e *Engine) check(ev domain.Event, p *domain.Process, program string) []Alert {
	if p.Key.IsZero() {
		return nil
	}
	line := e.procs.Lineage(p.Key)
	if program == "" && len(line) > 0 {
		program = line[0].Filename
	}
	if program == "" && len(line) > 0 {
		program = line[0].ExePath
	}
	if program == "" {
		program = p.Comm
	}
	f, ok := directShell(p, program)
	if !ok {
		return nil
	}
	if _, excepted := e.except.match(f.rule, p, line); excepted {
		e.stats.Excepted++
		return nil
	}
	e.stats.Signals++

	inc, change := e.incidentOf(p.Key, line), Change(0)
	switch {
	case inc == nil:
		inc, change = e.open(p.Key), Opened
	case f.severity > inc.severity || !slices.Contains(inc.rules, f.rule):
		change = Escalated
	}
	e.join(inc, p.Key, true)
	e.incidents.MoveToFront(inc.recent)
	inc.signals++
	inc.severity = max(inc.severity, f.severity)
	if !slices.Contains(inc.rules, f.rule) {
		inc.rules = append(inc.rules, f.rule)
	}
	if change == 0 {
		return nil
	}
	e.stats.Alerts++
	return []Alert{alert(ev, p, f, inc, change, line)}
}

// incidentOf returns the incident a process belongs to: its own, or that of
// the nearest process it descends from. The second case covers a process whose
// creation was not seen. It is nil when there is none.
func (e *Engine) incidentOf(key domain.ProcKey, line []proctable.Entry) *incident {
	if inc := e.members[key]; inc != nil {
		return inc
	}
	for i := range line {
		if inc := e.members[line[i].Key]; inc != nil {
			return inc
		}
	}
	return nil
}

// open starts an incident rooted at a process, giving up the one that has been
// quiet the longest when there is no room.
func (e *Engine) open(root domain.ProcKey) *incident {
	for e.incidents.Len() >= e.maxIncidents {
		e.evict()
	}
	e.lastID++
	inc := &incident{id: e.lastID, root: root, members: make(map[domain.ProcKey]struct{})}
	inc.recent = e.incidents.PushFront(inc)
	e.stats.Opened++
	return inc
}

// join ties a process to an incident. A process that already belongs to an
// incident stays where it is.
//
// When the engine is full, room is made only if makeRoom is set, by giving up
// other incidents. It is set for a process a rule fired on and not for one
// that only inherits: otherwise a suspect that creates processes without end
// would push every other incident out. A process that is not remembered still
// reaches the incident through the processes it descends from when a rule
// fires on it, as long as one of them is alive. If none is, its next signal
// opens a new incident: the bound costs an extra alert, never a missing one.
func (e *Engine) join(inc *incident, key domain.ProcKey, makeRoom bool) {
	if e.members[key] != nil {
		return
	}
	for len(e.members) >= e.maxMembers {
		if !makeRoom || !e.evictOther(inc) {
			return
		}
	}
	e.members[key] = inc
	e.pids[key.PID] = key
	inc.members[key] = struct{}{}
}

// forget removes a process from the members of the engine.
func (e *Engine) forget(key domain.ProcKey) {
	delete(e.members, key)
	if e.pids[key.PID] == key {
		delete(e.pids, key.PID)
	}
}

// evict gives up the incident that has been quiet the longest.
func (e *Engine) evict() {
	e.drop(e.incidents.Back().Value.(*incident))
}

// evictOther gives up the quietest incident that is not keep, and reports
// whether there was one.
func (e *Engine) evictOther(keep *incident) bool {
	for el := e.incidents.Back(); el != nil; el = el.Prev() {
		if inc := el.Value.(*incident); inc != keep {
			e.drop(inc)
			return true
		}
	}
	return false
}

// drop forgets an incident and the processes tied to it.
func (e *Engine) drop(inc *incident) {
	for key := range inc.members {
		e.forget(key)
	}
	e.incidents.Remove(inc.recent)
	e.stats.Evicted++
}

// alert builds the alert for a finding that opened an incident or made it
// worse.
func alert(ev domain.Event, p *domain.Process, f finding, inc *incident, change Change, line []proctable.Entry) Alert {
	a := Alert{
		BootNs:   ev.BootNs,
		Time:     ev.Time,
		Incident: inc.id,
		Change:   change,
		Severity: inc.severity,
		Rules:    slices.Clone(inc.rules),
		Rule:     f.rule,
		Reasons:  f.reasons,
		Peer:     f.peer,
		Trigger:  ev.Kind,
		Process:  *p,
		Root:     inc.root,
		Signals:  inc.signals,
	}
	if ev.Exec != nil {
		a.Filename, a.Args = ev.Exec.Filename, ev.Exec.Args
	}
	if len(line) == 0 {
		return a
	}
	self := &line[0]
	if ev.Exec == nil {
		a.Filename, a.Args = self.Filename, self.Args
	}
	a.ExePath, a.Cgroup, a.Container = self.ExePath, self.Cgroup, self.ContainerID
	a.Lineage = make([]Ancestor, len(line))
	for i := range line {
		a.Lineage[i] = Ancestor{Key: line[i].Key, Comm: line[i].Comm, ExePath: line[i].ExePath}
	}
	a.Complete = line[len(line)-1].Parent.IsZero()
	return a
}
