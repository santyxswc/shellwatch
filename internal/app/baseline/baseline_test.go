/*
 * @file baseline_test.go
 * @brief Tests of what is proposed as an exception and what never is.
 * @author Santiago Caicedo
 */

package baseline

import (
	"net/netip"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// program returns a process that runs a program of root.
func program(pid uint32, path, group string) proctable.Entry {
	return proctable.Entry{
		Process: domain.Process{
			Key: domain.ProcKey{PID: pid, StartNs: uint64(pid)}, Comm: "comm",
			Exe: domain.FileID{Dev: 1, Ino: uint64(pid)}, ExeMode: 0o100755,
		},
		ExePath: path, Cgroup: group,
	}
}

func TestWhatIsProposed(t *testing.T) {
	const unit = "/system.slice/ftp.service"
	user := program(9, "/usr/bin/ftpd", unit)
	user.ExeOwner = 1000
	shared := program(9, "/usr/bin/ftpd", unit)
	shared.ExeMode = 0o100775
	renamed := program(9, "/usr/bin/worker", unit)
	renamed.ExeName = "bash"
	launcher, shell, first := program(5, "/usr/sbin/xinetd", ""), program(6, "/usr/bin/bash", ""), program(1, "/usr/lib/systemd/systemd", "")
	owned := launcher
	owned.ExeOwner = 1000

	tests := []struct {
		name          string
		rule          detect.Rule
		line          []proctable.Entry
		cgroup, above string
		refused       bool
	}{
		{name: "a service", line: []proctable.Entry{program(9, "/usr/bin/ftpd", unit)}, cgroup: unit},
		{name: "an instance", line: []proctable.Entry{program(9, "/usr/bin/git", "/system.slice/system-git.slice/git@1-2.service")}, cgroup: "/system.slice/system-git.slice/*"},
		{name: "an instance with no slice of its own", line: []proctable.Entry{program(9, "/usr/bin/git", "/system.slice/git@1.service")}, refused: true},
		{name: "what starts it", line: []proctable.Entry{program(9, "/usr/bin/tftpd", "/user.slice/x"), shell, launcher, first}, above: "/usr/sbin/xinetd"},
		{name: "only shells and the first process above it", line: []proctable.Entry{program(9, "/usr/bin/tftpd", ""), shell, first}, refused: true},
		{name: "above it a program of a user", line: []proctable.Entry{program(9, "/usr/bin/tftpd", ""), owned}, refused: true},
		{name: "a shell", line: []proctable.Entry{program(9, "/usr/bin/bash", unit)}, refused: true},
		{name: "an interpreter", line: []proctable.Entry{program(9, "/usr/bin/python3.14", unit)}, refused: true},
		{name: "a shell under another name", line: []proctable.Entry{renamed}, refused: true},
		{name: "a program of a user", line: []proctable.Entry{user}, refused: true},
		{name: "a program that a group can write", line: []proctable.Entry{shared}, refused: true},
		{name: "a path with a line break", line: []proctable.Entry{program(9, "/usr/bin/x\ny", unit)}, refused: true},
		{name: "no path", line: []proctable.Entry{program(9, "", unit)}, refused: true},
		{name: "nothing known", refused: true},
		{name: "a privilege", rule: detect.UnearnedPrivilege, line: []proctable.Entry{program(9, "/usr/bin/ftpd", unit)}, refused: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.rule == "" {
				tt.rule = detect.DirectShell
			}
			f := New(proctable.New(proctable.Options{})).judge(&detect.Alert{Rule: tt.rule}, tt.line)
			if f.Cgroup != tt.cgroup || f.DescendsFrom != tt.above || (f.Refused != "") != tt.refused {
				t.Errorf("cgroup %q, descends from %q, refused %q", f.Cgroup, f.DescendsFrom, f.Refused)
			}
		})
	}
}

func TestAFileWithNoNameIsNotProposedAndIsListedUnderTheProgramThatAsked(t *testing.T) {
	line := []proctable.Entry{program(9, "/proc/self/fd/3", "/system.slice/docker.service")}
	a := &detect.Alert{Rule: detect.NamelessProgram, ExePath: "/proc/self/fd/3"}
	if f := New(proctable.New(proctable.Options{})).judge(a, line); f.Refused == "" || f.Cgroup != "" || f.Executable != "/proc/self/fd/3" {
		t.Errorf("with nobody known to have asked: proposed %+v", f)
	}
	a.Asker = &proctable.Image{Exe: domain.FileID{Dev: 1, Ino: 70}, ExePath: "/usr/bin/runc"}
	f := New(proctable.New(proctable.Options{})).judge(a, line)
	if f.Refused == "" || f.Cgroup != "" || f.DescendsFrom != "" || f.Executable != "/usr/bin/runc" || f.File != a.Asker.Exe {
		t.Errorf("proposed %+v", f)
	}
}

func TestWhatWasRefusedIsNotProposed(t *testing.T) {
	// Without the refusal this is the service of the first case above.
	const unit = "/system.slice/ftp.service"
	line := []proctable.Entry{program(9, "/usr/bin/ftpd", unit)}
	a := &detect.Alert{Rule: detect.DirectShell, Refused: &domain.Refused{Filename: "/bin/sh", ByFile: true}}
	if f := New(proctable.New(proctable.Options{})).judge(a, line); f.Refused == "" || f.Cgroup != "" || f.DescendsFrom != "" {
		t.Errorf("proposed %+v", f)
	}
}

// TestWhatAnIntruderRunsInAServiceIsNotProposed has a shell on a connection
// inside a service, and what is typed into it.
func TestWhatAnIntruderRunsInAServiceIsNotProposed(t *testing.T) {
	const unit = "/system.slice/web.service"
	c := New(proctable.New(proctable.Options{}))
	server, shell, id := program(5, "/usr/bin/httpd", unit), program(6, "/usr/bin/bash", unit), program(7, "/usr/bin/id", unit)
	a := &detect.Alert{Rule: detect.DirectShell}
	c.judge(a, []proctable.Entry{shell, server})
	if f := c.judge(a, []proctable.Entry{id, shell, server}); f.Refused == "" {
		t.Errorf("proposed %+v", f)
	}
	if f := c.judge(a, []proctable.Entry{server}); f.Refused != "" {
		t.Errorf("the server itself is refused: %s", f.Refused)
	}
}

func TestTheSameThingIsCountedAndNotRepeated(t *testing.T) {
	c := New(proctable.New(proctable.Options{}))
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i := range 5 {
		c.Signal(detect.Alert{
			Rule: detect.UnearnedPrivilege, ExePath: "/usr/bin/x", Time: at.Add(time.Duration(i) * time.Hour),
			Peer: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i+1)),
		})
	}
	got := c.Findings()
	if len(got) != 1 || got[0].Count != 5 || got[0].Last.Sub(got[0].First) != 4*time.Hour || len(got[0].Peers) != maxPeers {
		t.Fatalf("findings = %+v", got[0])
	}
	for i := range maxFindings + 10 {
		c.Signal(detect.Alert{Rule: detect.UnearnedPrivilege, ExePath: "/usr/bin/" + time.Duration(i).String()})
	}
	if len(c.Findings()) != maxFindings || c.LeftOut != 11 {
		t.Errorf("%d findings, %d left out", len(c.Findings()), c.LeftOut)
	}
}

func TestARelayedShellProposesTheRelay(t *testing.T) {
	table := proctable.New(proctable.Options{})
	relay := program(9, "/usr/lib/sshd-session", "")
	above := program(5, "/usr/bin/sshd", "")
	relay.Parent = above.Key
	for _, e := range []proctable.Entry{above, relay} {
		table.Apply(domain.Event{Kind: domain.KindSnapshot, Snapshot: &domain.Snapshot{Process: e.Process, ExePath: e.ExePath}})
	}
	c := New(table)
	c.Signal(detect.Alert{Rule: detect.RelayedShell, ExePath: "/usr/bin/bash", Relays: []detect.Relay{{Key: relay.Key}}})
	if f := c.Findings()[0]; f.Refused != "" || f.Executable != relay.ExePath || f.DescendsFrom != above.ExePath {
		t.Errorf("finding = %+v", f)
	}
}

func TestKernelCodeIsNotProposedAndIsListedUnderTheProgramThatLoads(t *testing.T) {
	line := []proctable.Entry{program(9, "/usr/bin/falco", "/system.slice/falco.service")}
	for _, rule := range []detect.Rule{detect.ForeignModule, detect.KernelProgram} {
		a := &detect.Alert{Rule: rule, ExePath: "/usr/bin/falco"}
		f := New(proctable.New(proctable.Options{})).judge(a, line)
		if f.Refused == "" || f.Cgroup != "" || f.DescendsFrom != "" || f.Executable != "/usr/bin/falco" || f.File != line[0].Exe {
			t.Errorf("%s: proposed %+v", rule, f)
		}
		if f := New(proctable.New(proctable.Options{})).judge(a, nil); f.Refused == "" || f.Executable != "/usr/bin/falco" {
			t.Errorf("%s with a process that is not known: proposed %+v", rule, f)
		}
	}
}

func TestAChangeToTheAccountsIsNotProposedAndIsListedUnderTheProgramThatMakesIt(t *testing.T) {
	line := []proctable.Entry{program(9, "/usr/bin/ansible", "/system.slice/ansible.service")}
	a := &detect.Alert{Rule: detect.AccountChange, ExePath: "/usr/bin/ansible"}
	f := New(proctable.New(proctable.Options{})).judge(a, line)
	if f.Refused == "" || f.Cgroup != "" || f.DescendsFrom != "" || f.Executable != "/usr/bin/ansible" || f.File != line[0].Exe {
		t.Errorf("proposed %+v", f)
	}
	if f := New(proctable.New(proctable.Options{})).judge(a, nil); f.Refused == "" || f.Executable != "/usr/bin/ansible" {
		t.Errorf("with a process that is not known: proposed %+v", f)
	}
}
