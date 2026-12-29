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

// Processes is what the engine asks about a process. It must already know the
// event that is being checked.
type Processes interface {
	// Get returns the process, when it is known. It is the first of what
	// Lineage returns, for the price of one process.
	Get(key domain.ProcKey) (proctable.Entry, bool)
	// Lineage returns the process itself, then the one that created it, and
	// so on.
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
	// MaxSuspects is the number of processes that are asked about because
	// they read what they run from a pipe or a terminal. Zero means 4096.
	MaxSuspects int
	// Exceptions is what was declared legitimate. It may be nil.
	Exceptions *Exceptions
	// OnSignal, when set, is called every time that a rule fires on something
	// no exception covers, also when that is not news and raises no alert.
	// Change is zero in those.
	OnSignal func(Alert)
}

// Defaults of Options.
const (
	defaultMaxIncidents = 4096
	defaultMaxMembers   = 65536
	defaultMaxSuspects  = 4096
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
	// Repeated counts the alerts that were not written because they said
	// exactly what others had said.
	Repeated uint64
	// Opened and Closed count incidents. One is closed when the last of its
	// processes exits.
	Opened uint64
	Closed uint64
	// Evicted counts incidents given up to stay within the bounds. What
	// their processes do afterwards opens a new incident.
	Evicted uint64
	// Asked counts the questions put to the kernel about who holds what, and
	// Unanswered the inquiries given up because an answer did not come.
	Asked      uint64
	Unanswered uint64
	// Refused counts the executions that the kernel side did not let happen.
	// Each one is a signal, and only the first of an incident is an alert.
	Refused uint64
	// Unwatched counts suspects given up to stay within the bounds. They are
	// not asked about again unless they start another program.
	Unwatched uint64
}

// incident is a group of signals that share a root: the first process a rule
// fired on, and everything it created afterwards.
type incident struct {
	id       uint64
	root     domain.ProcKey
	severity Severity
	rules    []Rule
	signals  uint64
	// located says that an alert of the incident named a remote end.
	located bool
	// refusals counts the executions that were refused in the incident.
	refusals uint64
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
// worse, by a higher severity or a rule it had not tripped, or when the remote
// end of its connection becomes known. A reverse shell that
// runs a hundred commands is one alert, and a hundred signals counted in it.
//
// An alert that is not urgent and that says exactly what others said is written
// a few times and then only counted, see alike.
type Engine struct {
	procs        Processes
	except       *Exceptions
	onSignal     func(Alert)
	repeats      *repeats
	maxIncidents int
	maxMembers   int

	// refusing holds the processes whose children have had a refusal told.
	// A shell that was given a connection runs each command in a copy of
	// itself, and each copy is an incident of its own; being refused is told
	// for the first and counted for the rest.
	refusing map[domain.ProcKey]struct{}
	// lockers holds the processes that took a lock of the files of the
	// accounts, until they exit.
	lockers map[domain.ProcKey]struct{}
	// aliases holds the files of the accounts that were seen being given
	// one more name in their directory. What is written under that name is
	// written into the file.
	aliases map[domain.FileID]accountAlias

	lastID    uint64
	incidents *list.List // of *incident, the most recently active first
	members   map[domain.ProcKey]*incident
	// pids maps a pid to the member that has it. A pid belongs to one process
	// at a time, so when it shows up with another start time the member that
	// had it is over, even if its exit was never seen.
	pids  map[uint32]domain.ProcKey
	stats Stats
	// helpers are the paths that the kernel may start a program from by
	// itself. It is nil until it is known.
	helpers map[string]bool
	// sizes are those of the shells and interpreters that were seen to run.
	sizes shellSizes

	// suspects are the processes worth asking about, watch their keys from
	// the oldest to the newest, and watchedPIDs the suspect that has a pid.
	maxSuspects int
	suspects    map[domain.ProcKey]*suspect
	watch       *list.List // of domain.ProcKey
	watchedPIDs map[uint32]domain.ProcKey
	// nextDue is the earliest time a suspect is due, and calledAt the time
	// the engine asked to be called back at, or zero.
	nextDue  uint64
	calledAt uint64
	// looked says whether a look was ever started, and lastLook when the
	// last one was.
	looked   bool
	lastLook uint64
	// inquiry is the one that is open, if any, and questions what is waiting
	// to be put to the kernel.
	inquiry   *inquiry
	questions []domain.Question
}

// New returns an engine that asks procs about processes.
func New(procs Processes, opts Options) *Engine {
	if opts.MaxIncidents <= 0 {
		opts.MaxIncidents = defaultMaxIncidents
	}
	if opts.MaxMembers <= 0 {
		opts.MaxMembers = defaultMaxMembers
	}
	if opts.MaxSuspects <= 0 {
		opts.MaxSuspects = defaultMaxSuspects
	}
	return &Engine{
		maxSuspects:  opts.MaxSuspects,
		suspects:     make(map[domain.ProcKey]*suspect),
		watch:        list.New(),
		watchedPIDs:  make(map[uint32]domain.ProcKey),
		nextDue:      never,
		procs:        procs,
		except:       opts.Exceptions,
		onSignal:     opts.OnSignal,
		repeats:      newRepeats(defaultMaxRoutines),
		sizes:        make(shellSizes),
		maxIncidents: opts.MaxIncidents,
		maxMembers:   opts.MaxMembers,
		incidents:    list.New(),
		members:      make(map[domain.ProcKey]*incident),
		pids:         make(map[uint32]domain.ProcKey),
		refusing:     make(map[domain.ProcKey]struct{}),
		lockers:      make(map[domain.ProcKey]struct{}),
		aliases:      make(map[domain.FileID]accountAlias),
	}
}

// maxRefusing bounds how many processes are remembered as having had a refusal
// told for a child. Past it they are all forgotten, which costs an alert that
// repeats and never one that is missing.
const maxRefusing = 1024

// toldRefused reports whether a refusal was already told for a child of a
// process, and remembers that one now is.
func (e *Engine) toldRefused(parent domain.ProcKey) bool {
	if parent.IsZero() {
		return false
	}
	if _, told := e.refusing[parent]; told {
		return true
	}
	if len(e.refusing) >= maxRefusing {
		clear(e.refusing)
	}
	e.refusing[parent] = struct{}{}
	return false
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
// Events must be given in stream order. What the engine wants to ask the
// kernel afterwards is in Questions.
func (e *Engine) Apply(ev domain.Event) []Alert {
	var alerts []Alert
	switch {
	case ev.Kind == domain.KindFork && ev.Fork != nil:
		p := &ev.Fork.Process
		e.reused(p.Key)
		e.inherit(p)
		alerts = e.check(ev, p, "", nil, false)
		e.spawned(p, ev.BootNs)
	case ev.Kind == domain.KindExec && ev.Exec != nil:
		e.reused(ev.Exec.Key)
		alerts = e.check(ev, &ev.Exec.Process, whatRuns(ev.Exec.ExeName, ev.Exec.Filename), ev.Exec.Args, true)
		if f, ok := unexpectedHelper(ev.Exec, e.helpers); ok {
			alerts = append(alerts, e.judged(ev, &ev.Exec.Process, f)...)
		}
		alerts = append(alerts, e.executed(ev)...)
	case ev.Kind == domain.KindSnapshot && ev.Snapshot != nil:
		e.reused(ev.Snapshot.Key)
		alerts = e.check(ev, &ev.Snapshot.Process, ev.Snapshot.ExePath, ev.Snapshot.Args, true)
	case ev.Kind == domain.KindExit && ev.Exit != nil:
		e.leave(ev.Exit.Proc)
		e.unwatch(ev.Exit.Proc)
		delete(e.refusing, ev.Exit.Proc)
		delete(e.lockers, ev.Exit.Proc)
	case ev.Kind == domain.KindHoldings && ev.Holdings != nil:
		alerts = e.answered(ev)
	case ev.Kind == domain.KindCreds && ev.Creds != nil:
		e.reused(ev.Creds.Key)
		alerts = e.gained(ev)
	case ev.Kind == domain.KindCode && ev.Code != nil:
		e.reused(ev.Code.Key)
		check := foreign
		if ev.Code.Helper {
			check = foreignHelper
		}
		if f, ok := check(ev.Code); ok {
			alerts = e.judged(ev, &ev.Code.Process, f)
		}
	case ev.Kind == domain.KindHelpers && ev.Helpers != nil:
		e.helpers = helperSet(ev.Helpers)
	case ev.Kind == domain.KindRefused && ev.Refused != nil:
		e.reused(ev.Refused.Key)
		alerts = e.refused(ev)
	case ev.Kind == domain.KindModule && ev.Module != nil:
		e.reused(ev.Module.Key)
		alerts = e.loaded(ev, &ev.Module.Process)
	case ev.Kind == domain.KindBPF && ev.BPF != nil:
		e.reused(ev.BPF.Key)
		alerts = e.loaded(ev, &ev.BPF.Process)
	case ev.Kind == domain.KindAccount && ev.Account != nil:
		e.reused(ev.Account.Key)
		alerts = e.changed(ev)
	}
	e.look(ev.BootNs)
	return alerts
}

// reused forgets the member and the suspect that had the pid of a process,
// when it is another process: its exit was missed.
func (e *Engine) reused(key domain.ProcKey) {
	if old, ok := e.pids[key.PID]; ok && old != key {
		e.leave(old)
	}
	if old, ok := e.watchedPIDs[key.PID]; ok && old != key {
		e.unwatch(old)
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

// check runs the rules that read the descriptors of a process and returns the
// alert, if what they found is news. program is what the event says the
// process runs; when it says nothing, the process table is asked. started
// says the event describes a program from its start, with args as its
// arguments: that is when a process can become one worth asking about.
func (e *Engine) check(ev domain.Event, p *domain.Process, program string, args []string, started bool) []Alert {
	if p.Key.IsZero() {
		return nil
	}
	if program == "" {
		// A process that starts no program here still runs the one it was
		// last seen to start, with the arguments it was given then.
		if self, known := e.procs.Get(p.Key); known {
			if program = whatRuns(self.ExeName, self.Filename); program == "" {
				program = self.ExePath
			}
			args = self.Args
		}
	}
	if program == "" {
		program = p.Comm
	}
	if started {
		e.sizes.learn(p, program)
		if like, ok := e.sizes.like(p, program); ok {
			like, given := applet(like, args)
			e.consider(p, like, given, true, ev.BootNs)
		} else {
			named, given := applet(program, args)
			e.consider(p, named, given, false, ev.BootNs)
		}
	}
	program, _ = applet(program, args)
	f, ok := directShell(p, program)
	if !ok {
		return nil
	}
	// Where the process comes from is asked only now. Nearly every event ends
	// above, and the answer is a copy of every process of the line.
	line := e.procs.Lineage(p.Key)
	if _, excepted := e.except.match(f.rule, p, line); excepted {
		e.stats.Excepted++
		return nil
	}
	return e.raise(ev, p, f, line)
}

// gained runs the rules that read a change of credentials, and returns the
// alert if what they found is news. One is for those that were installed and
// one for those that were not. A third looks at the program that they came from.
func (e *Engine) gained(ev domain.Event) []Alert {
	check := unearned
	if ev.Creds.Found {
		check = tampered
	}
	var alerts []Alert
	for _, check := range []func(*domain.Creds) (finding, bool){check, untrusted} {
		if f, ok := check(ev.Creds); ok {
			alerts = append(alerts, e.judged(ev, &ev.Creds.Process, f)...)
		}
	}
	return alerts
}

// judged takes what a rule found about a process and returns the alert, unless
// an exception covers it or it is not news.
func (e *Engine) judged(ev domain.Event, p *domain.Process, f finding) []Alert {
	if p.Key.IsZero() {
		return nil
	}
	line := e.procs.Lineage(p.Key)
	if _, excepted := e.except.match(f.rule, p, line); excepted {
		e.stats.Excepted++
		return nil
	}
	return e.raise(ev, p, f, line)
}

// executed runs the rule that reads which file an execution runs, and returns
// the alert if what it found is news. An exception for it names the program
// that asked for the execution: the file that runs has no name to go by.
func (e *Engine) executed(ev domain.Event) []Alert {
	p := &ev.Exec.Process
	if p.Key.IsZero() || !ev.Exec.Nameless {
		return nil
	}
	line := e.procs.Lineage(p.Key)
	var was proctable.Image
	if len(line) > 0 {
		was = line[0].Before
	}
	f, ok := nameless(ev.Exec, &was)
	if !ok {
		return nil
	}
	if !was.Exe.IsZero() {
		f.asker = &was
		asker := asking(p, &was)
		if _, excepted := e.except.match(f.rule, &asker, line); excepted {
			e.stats.Excepted++
			return nil
		}
	}
	return e.raise(ev, p, f, line)
}

// loaded runs the rule about what a process put into the kernel, a module or
// a BPF program, and returns the alert if what it found is news. Whether the
// process is in a container comes from its control group, as in every alert.
func (e *Engine) loaded(ev domain.Event, p *domain.Process) []Alert {
	if p.Key.IsZero() {
		return nil
	}
	line := e.procs.Lineage(p.Key)
	contained := len(line) > 0 && (line[0].ContainerID != "" || line[0].Pod.UID != "")
	var f finding
	var ok bool
	if ev.Module != nil {
		f, ok = foreignModule(ev.Module, contained)
	} else {
		f, ok = kernelProgram(ev.BPF, contained)
	}
	if !ok {
		return nil
	}
	if _, excepted := e.except.match(f.rule, p, line); excepted {
		e.stats.Excepted++
		return nil
	}
	return e.raise(ev, p, f, line)
}

// maxLockers bounds how many processes are remembered as holding a lock of the
// files of the accounts. Past it they are all forgotten, which costs an alert
// about a tool that did take the lock and never one that is missing.
const maxLockers = 1024

// maxAliases is how many files of the accounts with a second name are
// remembered. A machine has none, or one or two that vipw left.
const maxAliases = 256

// changed runs the rule about a change to a file of the directories where the
// accounts are, and returns the alert if what it found is news. Most changes
// there are to other files, and are dropped. A lock of the files of the
// accounts is remembered for its process.
func (e *Engine) changed(ev domain.Event) []Alert {
	c := ev.Account
	p := &c.Process
	if p.Key.IsZero() {
		return nil
	}
	known, aliased := e.aliases[c.File]
	aliased = aliased && !c.File.IsZero()
	alias, links := aliasOf(c)
	// A lock is a lock unless it is a name for a file of the accounts.
	if c.Role() == domain.AccountLock && !links && !aliased {
		if len(e.lockers) >= maxLockers {
			clear(e.lockers)
		}
		e.lockers[p.Key] = struct{}{}
		return nil
	}
	line := e.procs.Lineage(p.Key)
	_, locked := e.lockers[p.Key]
	ctx := accountContext{
		locked:    locked,
		contained: len(line) > 0 && (line[0].ContainerID != "" || line[0].Pod.UID != ""),
		suspect:   e.incidentOf(p.Key, line) != nil,
	}
	if aliased {
		ctx.alias, ctx.aliasRole = known.path, known.role
	}
	f, ok := accountChange(c, ctx)
	e.alias(c, alias, links)
	if !ok {
		return nil
	}
	if _, excepted := e.except.match(f.rule, p, line); excepted {
		e.stats.Excepted++
		return nil
	}
	return e.raise(ev, p, f, line)
}

// alias keeps up what is known about the other names of the files of the
// accounts. A file that is given one more name is noted down. A name of the
// accounts that goes to another file leaves the old one behind: what is
// written into that one no longer reaches the accounts.
func (e *Engine) alias(c *domain.AccountChange, alias accountAlias, links bool) {
	switch {
	case links && !c.File.IsZero():
		if len(e.aliases) >= maxAliases {
			clear(e.aliases)
		}
		e.aliases[c.File] = alias
	case listed(c.Role()) && replaces(c):
		for file, known := range e.aliases {
			if known.path == c.Path() && file != c.File {
				delete(e.aliases, file)
			}
		}
	}
}

// refused takes an execution that the kernel side did not let happen and
// returns the alert, if it is the first one of its incident.
//
// No exception is looked for. The kernel side lets through every program that
// an exception names, so one that it refused has none; and a refusal that
// happened is told whatever a file of exceptions says.
func (e *Engine) refused(ev domain.Event) []Alert {
	p := &ev.Refused.Process
	if p.Key.IsZero() {
		return nil
	}
	e.stats.Refused++
	f, _ := refusedShell(ev.Refused)
	return e.raise(ev, p, f, e.procs.Lineage(p.Key))
}

// raise takes what a rule found about a process that no exception covers,
// ties it to an incident and returns the alert, if it is news. line is the
// process and then the processes it descends from.
func (e *Engine) raise(ev domain.Event, p *domain.Process, f finding, line []proctable.Entry) []Alert {
	e.stats.Signals++

	inc, change := e.incidentOf(p.Key, line), Change(0)
	switch {
	case inc == nil:
		inc, change = e.open(p.Key), Opened
	case f.severity > inc.severity || !slices.Contains(inc.rules, f.rule):
		change = Escalated
	case f.rule == RelayedShell && f.peer.IsValid() && !inc.located:
		change = Located
	case f.refused && inc.refusals == 0 && !e.toldRefused(p.Parent):
		change = Refused
	}
	if f.refused {
		inc.refusals++
	}
	inc.located = inc.located || f.peer.IsValid()
	e.join(inc, p.Key, true)
	e.incidents.MoveToFront(inc.recent)
	inc.signals++
	inc.severity = max(inc.severity, f.severity)
	if !slices.Contains(inc.rules, f.rule) {
		inc.rules = append(inc.rules, f.rule)
	}
	if e.onSignal != nil {
		e.onSignal(alert(ev, p, f, inc, change, line))
	}
	if change == 0 {
		return nil
	}
	a := alert(ev, p, f, inc, change, line)
	if like, ok := alike(&a, f, line); ok {
		a.Times = e.repeats.seen(like)
		if !worthSaying(a.Times) {
			e.stats.Repeated++
			return nil
		}
		if a.Times > shownRepeats {
			a.Change = Repeated
		}
	}
	e.stats.Alerts++
	return []Alert{a}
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
		Relays:   f.relays,
		Trigger:  ev.Kind,
		Process:  *p,
		Root:     inc.root,
		Signals:  inc.signals,
		Refused:  ev.Refused,
		Refusals: inc.refusals,
		Asker:    f.asker,
	}
	if ev.Exec != nil {
		a.Filename, a.Args, a.ExeName = ev.Exec.Filename, ev.Exec.Args, ev.Exec.ExeName
		a.FilenameTruncated, a.ArgsTruncated = ev.Exec.FilenameTruncated, ev.Exec.ArgsTruncated
	}
	a.Creds, a.Code = ev.Creds, ev.Code
	a.Module, a.BPF, a.Account = ev.Module, ev.BPF, ev.Account
	a.Helper = ev.Exec != nil && ev.Exec.Helper || ev.Code != nil && ev.Code.Helper
	if len(line) == 0 {
		return a
	}
	self := &line[0]
	// While an execution installs its credentials and maps its program, the
	// process already runs another image than the one it was last seen to
	// start, and what that one is called comes in the event of the execution,
	// after this one. If the credentials were found later, that event has
	// already come.
	executing := ev.Creds != nil && ev.Creds.InExec && !ev.Creds.Found || ev.Code != nil && ev.Code.InExec
	switch {
	case ev.Exec != nil, executing:
	default:
		a.Filename, a.Args, a.ExeName = self.Filename, self.Args, self.ExeName
		a.FilenameTruncated, a.ArgsTruncated = self.FilenameTruncated, self.ArgsTruncated
	}
	a.ExePath, a.Cgroup, a.Container, a.Pod = self.ExePath, self.Cgroup, self.ContainerID, self.Pod
	a.Lineage = make([]Ancestor, len(line))
	for i := range line {
		a.Lineage[i] = Ancestor{Key: line[i].Key, Comm: line[i].Comm, ExePath: line[i].ExePath, ExeLayer: line[i].ExeLayer}
	}
	if executing {
		// Nor is the path of the file it ran before that of the one it runs.
		a.ExePath, a.Lineage[0].ExePath, a.Lineage[0].ExeLayer = "", "", domain.FileID{}
	}
	a.Complete = line[len(line)-1].Parent.IsZero()
	return a
}
