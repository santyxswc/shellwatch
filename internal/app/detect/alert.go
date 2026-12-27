/*
 * @file alert.go
 * @brief What the detections say: severities, rules, and the alert that tells an incident was opened or got worse.
 * @author Santiago Caicedo
 */

// Package detect decides what the facts captured in the kernel mean. Each
// detection is an invariant of kernel state, checked at a point a process
// cannot avoid, and what the detections find is grouped into incidents so that
// one intrusion is one thing to look at.
//
// Like the process table it works from, it has no I/O, no clock and no
// goroutines: a recording replays to exactly the same alerts.
package detect

import (
	"net/netip"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Severity says how much an alert deserves attention.
type Severity uint8

// Severities, from the least to the most urgent.
const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String returns the name of the severity.
func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Rule names a detection.
type Rule string

// DirectShell is the detection of a program whose standard descriptors are a
// network socket: the shape of a reverse shell and of a bind shell.
const DirectShell Rule = "R1"

// RelayedShell is the detection of a shell that reads its commands from a
// pipe, a socket of the machine or a pseudo-terminal, when both what it reads
// and what it writes lead to a process that holds a network connection.
const RelayedShell Rule = "R2"

// UnearnedPrivilege is the detection of a process that became root, or took
// capabilities, with nothing in its old credentials that allowed it: no path
// the kernel itself gives to them.
const UnearnedPrivilege Rule = "P1"

// TamperedCredentials is the detection of a process whose credentials are not
// the last ones the kernel installed on it: somebody wrote over them.
const TamperedCredentials Rule = "P2"

// ForeignCode is the detection of a process that a set-user-ID program, or one
// with capabilities, gave privileges to and that runs code of somebody else.
const ForeignCode Rule = "P3"

// UntrustedProgram is the detection of a program that makes whoever executes it
// root, and that somebody other than root controls or could have put where it
// is.
const UntrustedProgram Rule = "P4"

// UnexpectedHelper is the detection of a program that the kernel starts by
// itself and was not set up to start, or that somebody other than root
// controls.
const UnexpectedHelper Rule = "P5"

// NamelessProgram is the detection of a program whose file had no name in any
// directory when it was executed: it was only in memory, or it had been
// removed.
const NamelessProgram Rule = "X1"

// ForeignModule is the detection of a module that the kernel took and that is
// not one of its own, or that did not come from where its modules are kept.
const ForeignModule Rule = "K1"

// KernelProgram is the detection of a BPF program that the kernel took and
// that can see or change the whole machine.
const KernelProgram Rule = "K2"

// AccountChange is the detection of a change to a file that says who may log
// in to the machine or who may become root, made in a way that the tools of a
// system do not use.
const AccountChange Rule = "A1"

// RuleInfo describes a rule to whoever reads its alerts.
type RuleInfo struct {
	// Name is a short name in words.
	Name string
	// Summary says what the rule checks, in one sentence.
	Summary string
	// Techniques are the MITRE ATT&CK techniques the rule gives evidence of.
	Techniques []string
}

// Info returns the description of the rule. It is the zero value for a rule
// that does not exist.
func (r Rule) Info() RuleInfo {
	switch r {
	case DirectShell:
		return RuleInfo{
			Name:       "direct-shell",
			Summary:    "Standard input, output or error of a process is a network socket.",
			Techniques: []string{"T1059.004"},
		}
	case RelayedShell:
		return RuleInfo{
			Name:       "relayed-shell",
			Summary:    "A shell reads its commands from a pipe or a terminal, and both its input and its output lead to a process that holds a network connection.",
			Techniques: []string{"T1059.004"},
		}
	case UnearnedPrivilege:
		return RuleInfo{
			Name:       "unearned-privilege",
			Summary:    "A process became root, or took capabilities, that its old credentials did not allow it to take.",
			Techniques: []string{"T1068"},
		}
	case TamperedCredentials:
		return RuleInfo{
			Name:       "tampered-credentials",
			Summary:    "A process has other credentials than the last ones the kernel installed on it.",
			Techniques: []string{"T1068"},
		}
	case ForeignCode:
		return RuleInfo{
			Name:       "foreign-code",
			Summary:    "A process with privileges that a program gave it runs code from a file that is not under the control of root.",
			Techniques: []string{"T1548.001", "T1574"},
		}
	case UntrustedProgram:
		return RuleInfo{
			Name:       "untrusted-program",
			Summary:    "A program made its process root, and the program or the directory it is in is not under the control of root.",
			Techniques: []string{"T1548.001", "T1068"},
		}
	case UnexpectedHelper:
		return RuleInfo{
			Name:       "unexpected-helper",
			Summary:    "The kernel started a program by itself that it was not set up to start, or that is not under the control of root.",
			Techniques: []string{"T1068", "T1611"},
		}
	case NamelessProgram:
		return RuleInfo{
			Name:       "nameless-program",
			Summary:    "A process runs a program whose file had no name in any directory when it was executed.",
			Techniques: []string{"T1620", "T1070.004"},
		}
	case ForeignModule:
		return RuleInfo{
			Name:       "foreign-module",
			Summary:    "A process put a module into the kernel that is not one of the kernel's own, or that did not come from where its modules are kept.",
			Techniques: []string{"T1547.006", "T1014"},
		}
	case KernelProgram:
		return RuleInfo{
			Name:       "kernel-program",
			Summary:    "A process loaded a BPF program into the kernel that can see or change the whole machine.",
			Techniques: []string{"T1014"},
		}
	case AccountChange:
		return RuleInfo{
			Name:       "account-change",
			Summary:    "A process changed a file that says who may log in to the machine or who may become root, and not the way the tools of the system do.",
			Techniques: []string{"T1136.001", "T1098", "T1548.003"},
		}
	default:
		return RuleInfo{}
	}
}

// Change says why an alert was raised.
type Change uint8

// Reasons for an alert.
const (
	// Opened is the first sign of an incident.
	Opened Change = iota + 1
	// Escalated is an incident that became more severe or tripped another
	// rule.
	Escalated
	// Repeated is an incident that says exactly what many before it said. Those
	// in between were counted and not written.
	Repeated
	// Located is an incident that was opened before the connection behind it
	// had a remote end, and whose remote end is known now.
	Located
	// Refused is an incident that was open already, and one of whose
	// processes has now been refused an execution for the first time.
	Refused
)

// String returns the name of the change.
func (c Change) String() string {
	switch c {
	case Opened:
		return "opened"
	case Escalated:
		return "escalated"
	case Repeated:
		return "repeated"
	case Located:
		return "located"
	case Refused:
		return "refused"
	default:
		return "unknown"
	}
}

// Ancestor is one process in the lineage of the subject of an alert.
type Ancestor struct {
	Key  domain.ProcKey
	Comm string
	// ExePath is the path of its image when one is known. Like Comm it is
	// chosen by the watched system: shown, never used to decide.
	ExePath string
	// ExeLayer is the file of the layer that the image comes from, when it is
	// on an overlay. It is what an exception for a container names.
	ExeLayer domain.FileID
}

// Relay is a process that stands between the subject of an alert and the
// network: it holds the other end of what the subject reads or writes, and a
// network connection.
type Relay struct {
	Key domain.ProcKey
	// Comm and ExePath are those of the relay when the process table knows
	// it. They are chosen by the watched system: shown, never used to decide.
	Comm    string
	ExePath string
	// ExeLayer is the file of the layer that its image comes from, when it is
	// on an overlay.
	ExeLayer domain.FileID
	// Input says the subject reads from it, and Output that the subject
	// writes to it.
	Input  bool
	Output bool
	// InputVia and OutputVia are the processes that pass the data on between
	// the subject and the relay on each side, when the relay does not hold
	// the other end itself. They are zero otherwise.
	InputVia  domain.ProcKey
	OutputVia domain.ProcKey
	// Socket is a connection the relay holds. When it holds several, one with
	// a remote end is shown.
	Socket domain.Socket
}

// Alert tells that an incident was opened or got worse. It carries what is
// needed to judge it without going back to the events.
type Alert struct {
	// BootNs and Time are those of the event that caused the alert.
	BootNs uint64
	Time   time.Time
	// Incident numbers the incident within a run, from 1.
	Incident uint64
	Change   Change
	// Severity is the highest seen in the incident so far, and Rules every
	// rule it has tripped, in the order they first did.
	Severity Severity
	Rules    []Rule
	// Rule is the one that caused this alert, and Reasons what it saw, in
	// words made by the sensor.
	Rule    Rule
	Reasons []string
	// Peer is the remote end of the connection the rule saw, when there is
	// one.
	Peer netip.AddrPort
	// Relays are the processes between the subject and the network, for a
	// rule that finds the connection in another process.
	Relays []Relay
	// Trigger is the kind of event the rule was checked on.
	Trigger domain.Kind
	// Process is the subject as the kernel described it at that instant, its
	// descriptors included.
	Process domain.Process
	// Filename, Args and ExePath are those of the program the subject runs.
	// They are chosen by the watched system. ExeName is the name of the file
	// that runs, which is another one when Filename is a link or a script.
	Filename string
	Args     []string
	ExeName  string
	ExePath  string
	// FilenameTruncated and ArgsTruncated say that those did not fit in the
	// record they came in.
	FilenameTruncated bool
	ArgsTruncated     bool
	// Helper is set when the kernel started the subject by itself, to run a
	// program that no process asked for.
	Helper bool
	// Creds is the change of credentials the alert is about, for a rule that
	// reads one. It is nil for the others.
	Creds *domain.Creds
	// Code is the file that the process is going to run code from, for an
	// alert that comes from one.
	Code *domain.Code
	// Refused is the execution that was not let happen, for an alert that
	// comes from one. The subject is then the process that asked for it.
	Refused *domain.Refused
	// Refusals is how many executions have been refused in the incident so
	// far, this one included. Only the first one raises an alert.
	Refusals uint64
	// Asker is the program that asked for the execution, for an alert about
	// the file that was executed. It is nil for the others, and when the
	// subject was not seen to run anything before.
	Asker *proctable.Image
	// Module is the module that the subject put into the kernel, and BPF the
	// program that it loaded there, for an alert that comes from one.
	Module *domain.Module
	BPF    *domain.BPFProgram
	// Account is the change to a file of the accounts that the subject made,
	// for an alert that comes from one.
	Account *domain.AccountChange
	// Lineage is the subject and then the processes it descends from, as far
	// as they are known. Complete says whether it reaches the first process of
	// the machine.
	Lineage  []Ancestor
	Complete bool
	// Cgroup and Container place the subject, when known.
	Cgroup    string
	Container string
	// Pod is the pod of Kubernetes that the subject runs in, when its control
	// group is that of one. The names in it are those that the node gave.
	Pod proctable.Pod
	// Root is the process the incident started with, and Signals how many
	// times a rule has fired in the incident, this one included.
	Root    domain.ProcKey
	Signals uint64
	// Times is how many alerts have said exactly this, this one included. It is
	// zero for an alert that is written every time.
	Times uint64
}
