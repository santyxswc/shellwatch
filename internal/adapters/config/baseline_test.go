/*
 * @file baseline_test.go
 * @brief Tests of the file that a baseline proposes: refused as it is, accepted once it was reviewed.
 * @author Santiago Caicedo
 */

package config

import (
	"bytes"
	"io/fs"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/baseline"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// proposal returns what is written for two services with one program each of
// the same name, and for a shell with hostile arguments.
func proposal(t *testing.T, resolve func(string) (Identity, error)) string {
	t.Helper()
	table := proctable.New(proctable.Options{})
	c := baseline.New(table)
	for i, p := range []struct{ path, group string }{
		{"/usr/bin/Ftpd", `/system.slice/a\x2db.service`}, {"/usr/sbin/Ftpd", "/system.slice/b.service"}, {"/usr/bin/bash", "/system.slice/c.service"},
	} {
		key, group := domain.ProcKey{PID: uint32(i + 2), StartNs: 1}, uint64(i+1)
		proc := domain.Process{Key: key, Exe: domain.FileID{Dev: 1, Ino: uint64(i + 1)}, ExeMode: 0o100755, CgroupID: group}
		table.Apply(domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: group, Path: p.group}})
		table.Apply(domain.Event{Kind: domain.KindSnapshot, Snapshot: &domain.Snapshot{
			Process: proc, ExePath: p.path, Args: []string{"x\nexceptions: []\u202e"},
		}})
		c.Signal(detect.Alert{Rule: detect.DirectShell, Process: proc, ExePath: p.path})
	}
	var out bytes.Buffer
	if err := WriteBaseline(&out, c, resolve); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// onDisk is a machine that has the programs that were recorded.
func onDisk(path string) (Identity, error) {
	inodes := map[string]uint64{"/usr/bin/Ftpd": 1, "/usr/sbin/Ftpd": 2}
	if inodes[path] == 0 {
		return Identity{}, fs.ErrNotExist
	}
	return Identity{File: domain.FileID{Dev: 1, Ino: inodes[path]}, Mode: 0o100755}, nil
}

func TestAProposalIsRefusedUntilItHasReasons(t *testing.T) {
	text := proposal(t, onDisk)
	doc, err := parseExceptions([]byte(text))
	if err == nil {
		for i := range doc.Exceptions {
			if err = doc.Exceptions[i].check(); err != nil {
				break
			}
		}
	}
	if err == nil || !strings.Contains(err.Error(), "reason") {
		t.Fatalf("err = %v, want one about the reason\n%s", err, text)
	}

	reviewed := strings.ReplaceAll(text, `reason: ""`, "reason: it is the ftp server")
	doc, err = parseExceptions([]byte(reviewed))
	if err != nil {
		t.Fatalf("%v\n%s", err, reviewed)
	}
	if len(doc.Exceptions) != 2 {
		t.Fatalf("%d exceptions, want 2: the shell is not one\n%s", len(doc.Exceptions), text)
	}
	for i, want := range []struct{ id, group string }{{"ftpd-r1", `/system.slice/a\x2db.service`}, {"ftpd-r1-2", "/system.slice/b.service"}} {
		e := &doc.Exceptions[i]
		if err := e.check(); err != nil || e.ID != want.id || e.Cgroup != want.group {
			t.Errorf("exception %+v, err = %v", e, err)
		}
	}
}

func TestAProposalSaysWhatToLookAt(t *testing.T) {
	text := proposal(t, onDisk)
	for _, want := range []string{"LOOK AT THESE FIRST", `R1 direct-shell "/usr/bin/bash": it is a shell`, `arguments: "x\nexceptions: []\u202e"`} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	if strings.Contains(text, "not the file that was recorded") {
		t.Error("a path is said to be another file, and it is not")
	}
	elsewhere := proposal(t, func(string) (Identity, error) { return Identity{}, fs.ErrNotExist })
	if n := strings.Count(elsewhere, "not the file that was recorded"); n != 2 {
		t.Errorf("%d paths are said to be another file, want 2", n)
	}
}

func TestNothingFoundIsAFileThatLoads(t *testing.T) {
	var out bytes.Buffer
	if err := WriteBaseline(&out, baseline.New(proctable.New(proctable.Options{})), nil); err != nil {
		t.Fatal(err)
	}
	if doc, err := parseExceptions(out.Bytes()); err != nil || len(doc.Exceptions) != 0 {
		t.Errorf("err = %v\n%s", err, out.String())
	}
}
