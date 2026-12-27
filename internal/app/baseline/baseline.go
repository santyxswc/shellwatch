/*
 * @file baseline.go
 * @brief Sorts what the rules found on a machine into what an exception could cover and what somebody has to look at.
 * @author Santiago Caicedo
 */

// Package baseline prepares the exceptions of a machine from what the rules
// find on it. It proposes and never decides: what it is shown can hold an
// attack, and a sensor that learned that by itself would be told by the
// intruder what to ignore.
package baseline

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// maxPeers is how many remote ends are kept for each finding.
const maxPeers = 3

// maxFindings bounds how many different findings are kept. The rest is counted.
const maxFindings = 1024

// Finding is something that a rule found, one or more times.
type Finding struct {
	Rule detect.Rule
	// Executable is the path of the program that an exception would name, and
	// File its identity.
	Executable string
	File       domain.FileID
	// DescendsFrom and Cgroup are where an exception would expect it. Only one
	// of them is set.
	DescendsFrom string
	Cgroup       string
	// Refused says why no exception is proposed. It is empty for a proposal.
	Refused string

	// Count, First, Last, Args, Lineage and Peers are for whoever judges it.
	Count       uint64
	First, Last time.Time
	Args        []string
	Lineage     []string
	Peers       []string
}

// Collector gathers what the rules find.
type Collector struct {
	table    *proctable.Table
	findings []*Finding
	byKey    map[string]*Finding
	// shells are the shells and interpreters that had a connection. What they
	// start has it too.
	shells map[domain.ProcKey]bool
	// LeftOut counts the signals that were not kept because there were too
	// many different ones.
	LeftOut uint64
}

// New returns a Collector that asks a process table about the processes.
func New(table *proctable.Table) *Collector {
	return &Collector{table: table, byKey: make(map[string]*Finding), shells: make(map[domain.ProcKey]bool)}
}

// Findings returns what was gathered, in the order it was first seen.
func (c *Collector) Findings() []*Finding {
	return c.findings
}

// Signal takes one signal of the engine. An exception for a relayed shell
// names the relay, so there is a finding for each of them.
func (c *Collector) Signal(a detect.Alert) {
	if a.Rule != detect.RelayedShell {
		c.add(&a, c.table.Lineage(a.Process.Key), a.Peer.IsValid(), a.Peer.String())
		return
	}
	for i := range a.Relays {
		remote := a.Relays[i].Socket.Remote
		c.add(&a, c.table.Lineage(a.Relays[i].Key), remote.IsValid(), remote.String())
	}
}

// add counts a signal about the first process of line.
func (c *Collector) add(a *detect.Alert, line []proctable.Entry, hasPeer bool, peer string) {
	f := c.judge(a, line)
	key := fmt.Sprintf("%q", []string{string(f.Rule), f.Executable, f.DescendsFrom, f.Cgroup, f.Refused, fmt.Sprint(f.File)})
	have := c.byKey[key]
	if have == nil {
		if len(c.findings) >= maxFindings {
			c.LeftOut++
			return
		}
		have = f
		have.First = a.Time
		for i := range line {
			have.Lineage = append(have.Lineage, line[i].Comm)
		}
		if len(line) > 0 {
			have.Args = line[0].Args
		}
		c.byKey[key] = have
		c.findings = append(c.findings, have)
	}
	have.Count++
	have.Last = a.Time
	if hasPeer && len(have.Peers) < maxPeers && !slices.Contains(have.Peers, peer) {
		have.Peers = append(have.Peers, peer)
	}
}

// judge decides whether an exception can be proposed for the first process of
// line, and which.
func (c *Collector) judge(a *detect.Alert, line []proctable.Entry) *Finding {
	f := &Finding{Rule: a.Rule, Executable: a.ExePath}
	refuse := func(why string) *Finding {
		f.Refused, f.DescendsFrom, f.Cgroup = why, "", ""
		return f
	}
	if a.Rule == detect.NamelessProgram {
		// What an exception would name is the program that asked, and only a
		// person can say that it does so by design.
		if a.Asker != nil && a.Asker.ExePath != "" {
			f.Executable, f.File = a.Asker.ExePath, a.Asker.Exe
		}
		return refuse("it runs a file with no name: an exception names the program that asked for it, and is written by hand")
	}
	if a.Rule == detect.ForeignModule || a.Rule == detect.KernelProgram {
		// A tool that watches the machine loads programs by design, and so
		// does an implant. Which one this is, only a person can say.
		if len(line) > 0 {
			f.Executable, f.File = line[0].ExePath, line[0].Exe
		}
		return refuse("it puts code into the kernel: an exception names the program that loads it, and is written by hand")
	}
	if a.Rule == detect.AccountChange {
		// An administrator changes these files by hand, and so does an
		// intruder. Which one this is, only a person can say.
		if len(line) > 0 {
			f.Executable, f.File = line[0].ExePath, line[0].Exe
		}
		return refuse("it changes the files of the accounts: an exception names the program that does it, and is written by hand")
	}
	if a.Rule != detect.DirectShell && a.Rule != detect.RelayedShell {
		return refuse("no program of a system is known to need an exception for this rule")
	}
	if a.Refused != nil {
		// The subject is the process that asked, and what the rule is about is
		// a shell: the file it asked for, or the program it runs.
		return refuse("the sensor refused an execution here: what was asked for is a shell on a connection, or a shell asked for it")
	}
	if len(line) == 0 {
		return refuse("the process is not known: its creation was not recorded")
	}
	self := &line[0]
	f.Executable, f.File = self.ExePath, self.Exe
	switch {
	case !writable(self.ExePath):
		return refuse("the path of the program is not known, or cannot be written in the file")
	case detect.RunsCommands(self.ExePath) || detect.RunsCommands(self.ExeName):
		c.shells[self.Key] = true
		return refuse("it is a shell or an interpreter with a connection: an exception for it would cover every reverse shell in that place")
	case !detect.OnlyRootWrites(self.ExeOwner, self.ExeMode):
		return refuse("somebody other than root can change the program")
	}
	// Whoever breaks into a service runs the programs of root there, on their
	// connection. An exception for one would hide the next intruder.
	if slices.ContainsFunc(line[1:], func(up proctable.Entry) bool { return c.shells[up.Key] }) {
		return refuse("it was started by a shell or an interpreter that has the connection")
	}
	if f.Cgroup = service(self.Cgroup); f.Cgroup != "" {
		return f
	}
	for i := 1; i < len(line); i++ {
		up := &line[i]
		// The first process is above everything, and a shell above a great
		// deal: neither narrows anything.
		if up.Key.PID == 1 || up.KernelThread || up.Exe == self.Exe || !writable(up.ExePath) || !detect.OnlyRootWrites(up.ExeOwner, up.ExeMode) ||
			detect.RunsCommands(up.ExePath) || detect.RunsCommands(up.ExeName) {
			continue
		}
		f.DescendsFrom = up.ExePath
		return f
	}
	return refuse("nothing says where it is expected: it is in no service, and descends from nothing that is not a shell")
}

// service returns the pattern for the control group of a service of the
// system, or nothing for any other group. The name of one instance of a
// template is another one every time, so all of them are named.
func service(group string) string {
	const system = "/system.slice/"
	if !strings.HasPrefix(group, system) || !writable(group) || detect.CheckCgroup(group) != nil {
		return ""
	}
	parts := strings.Split(group, "/")
	for i, part := range parts {
		if strings.Contains(part, "@") {
			if i < 3 {
				return "" // it would be all of /system.slice
			}
			return strings.Join(parts[:i], "/") + "/*"
		}
	}
	return group
}

// writable reports whether a path can be written in the file of exceptions as
// it is, and read there by a person.
func writable(name string) bool {
	if !path.IsAbs(name) || path.Clean(name) != name {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r > '~' })
}
