/*
 * @file size_test.go
 * @brief Checks that no alert makes a line that a log service would break in two, and what is left out to keep it short.
 * @author Santiago Caicedo
 */

package ocsf

import (
	"bytes"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/adapters/alertline"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// journalLine is where the journal of systemd breaks a line, unless it is set
// up otherwise.
const journalLine = 48 << 10

// lineOf returns the line of an alert.
func lineOf(t *testing.T, a detect.Alert) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := NewWriter(&buf, origin()).Alert(a); err != nil {
		t.Fatalf("Alert: %v", err)
	}
	return buf.Bytes()
}

// longest returns an alert with everything as long as it can be, and with that
// many processes in its lineage, each with a program on an overlay.
func longest(ancestors uint32) detect.Alert {
	a := relayedShell()
	hostile := func(n int) string { return "/" + strings.Repeat("\x1b", n-1) }
	a.Filename, a.ExePath, a.ExeName, a.Cgroup = hostile(255), hostile(255), hostile(63), hostile(255)
	a.Process.Comm = hostile(15)
	a.Args = []string{hostile(512)}
	// The names of a pod are no longer than this where the kubelet made them.
	a.Pod = proctable.Pod{UID: hostile(64), Namespace: hostile(63), Name: hostile(253), Container: hostile(63)}
	for len(a.Relays) < 100 {
		a.Relays = append(a.Relays, a.Relays[0])
	}
	for i := range a.Relays {
		a.Relays[i].Comm, a.Relays[i].ExePath = hostile(15), hostile(255)
	}
	a.Code = code()
	a.Code.Path = strings.Repeat(hostile(64), 8)
	change := untrustedProgram().Creds
	change.ProgramPath = a.Code.Path
	change.Old.Effective, change.Old.Permitted = ^domain.CapSet(0), ^domain.CapSet(0)
	change.New.Effective, change.New.Permitted = ^domain.CapSet(0), ^domain.CapSet(0)
	a.Creds = change
	a.Lineage = nil
	for pid := uint32(1000); pid > 1000-ancestors; pid-- {
		a.Lineage = append(a.Lineage, detect.Ancestor{
			Key: domain.ProcKey{PID: pid, StartNs: ^uint64(0)}, Comm: hostile(15), ExePath: hostile(255),
			ExeLayer: domain.FileID{Dev: 1, Ino: ^uint64(0)},
		})
	}
	a.Process.Key, a.Process.Parent = a.Lineage[0].Key, domain.ProcKey{}
	if ancestors > 1 {
		a.Process.Parent = a.Lineage[1].Key
	}
	a.Complete = true
	return a
}

// TestTheLongestAlertFitsInOneRecordOfTheJournal builds the longest alert that
// whoever is watched can bring about: as many ancestors as are kept, many
// relays, and names made of characters that are written as escapes.
func TestTheLongestAlertFitsInOneRecordOfTheJournal(t *testing.T) {
	line := lineOf(t, longest(64))
	if n := len(line); n >= journalLine || n > alertline.MaxLine+len(`"lineage_left_out":99,"relays_left_out":99,"is_truncated":true,`) {
		t.Errorf("the line has %d bytes; the journal breaks one of %d", n, journalLine)
	}
	got := valid(t, line)
	ancestry, _ := at(got, "evidences.0.process.ancestry").([]any)
	layers, _ := at(got, "unmapped.lineage").([]any)
	evidences, _ := at(got, "evidences").([]any)
	relays, _ := at(got, "unmapped.relays").([]any)
	left := func(name string) int {
		n, _ := at(got, name).(interface{ Int64() (int64, error) })
		if n == nil {
			return 0
		}
		v, _ := n.Int64()
		return int(v)
	}
	// The subject is not in the ancestry: there were 63 over it.
	if len(ancestry)+left("unmapped.lineage_left_out") != 63 || len(ancestry) < 2 {
		t.Errorf("%d ancestors are kept and %d left out; there were 63", len(ancestry), left("unmapped.lineage_left_out"))
	}
	if len(relays)+left("unmapped.relays_left_out") != 100 || len(relays) < 3 {
		t.Errorf("%d relays are kept and %d left out; there were 100", len(relays), left("unmapped.relays_left_out"))
	}
	// What is left out goes from both places that it is in.
	if len(evidences) != len(relays)+1 {
		t.Errorf("%d pieces of evidence for the subject and %d relays", len(evidences), len(relays))
	}
	if len(layers) != len(ancestry)+1 {
		t.Errorf("%d files of layers for the subject and %d ancestors", len(layers), len(ancestry))
	}
	for i := range relays {
		if id := at(got, "evidences."+itoa(i+1)+".process.uid"); id == nil || id != at(got, "unmapped.relays."+itoa(i)+".entity_id") {
			t.Fatalf("relay %d is not the process of the evidence after the subject: %v", i, id)
		}
	}
	expect(t, got, map[string]string{
		"metadata.is_truncated":                  "true",
		"evidences.0.process.pid":                "1000",
		"evidences.0.process.ancestry.0":         `{"name":"/\u001b\u001b\u001b\u001b\u001b\u001b\u001b\u001b\u001b\u001b\u001b\u001b\u001b\u001b","path":"/` + strings.Repeat(`\u001b`, 254) + `","pid":999,"uid":"0b5c1f9e-1111-2222-3333-444455556666-999-18446744073709551615"}`,
		"evidences.0.process.parent_process.pid": "999",
	})
	t.Logf("%d bytes, %d ancestors and %d relays kept", len(line), len(ancestry), len(relays))
}

func TestAnAlertThatFitsIsWrittenWhole(t *testing.T) {
	a := relayedShell()
	a.Relays = append(a.Relays, a.Relays[0])
	a.Lineage = append(a.Lineage, detect.Ancestor{Key: key(2), Comm: "init", ExeLayer: domain.FileID{Dev: 1, Ino: 5}})
	got := valid(t, lineOf(t, a))
	expect(t, got, map[string]string{
		"unmapped.lineage_left_out": "null", "unmapped.relays_left_out": "null", "metadata.is_truncated": "null",
	})
	if ancestry, _ := at(got, "evidences.0.process.ancestry").([]any); len(ancestry) != 3 {
		t.Errorf("%d ancestors, want 3", len(ancestry))
	}
	if evidences, _ := at(got, "evidences").([]any); len(evidences) != 3 {
		t.Errorf("%d pieces of evidence, want the subject and two relays", len(evidences))
	}
}

// The farthest ancestors go first, and the nearest one is the last to go. The
// parent stays in its own place even then.
func TestTheNearestAncestorsAreKept(t *testing.T) {
	a := subject(detect.DirectShell)
	a.Lineage = a.Lineage[:1]
	for i := range 300 {
		a.Lineage = append(a.Lineage, detect.Ancestor{Key: key(uint32(2000 + i)), Comm: "bash", ExePath: "/" + strings.Repeat("p", 500)})
	}
	a.Process.Parent = a.Lineage[1].Key
	got := valid(t, lineOf(t, a))
	ancestry, _ := at(got, "evidences.0.process.ancestry").([]any)
	if len(ancestry) == 0 || len(ancestry) >= 300 {
		t.Fatalf("%d ancestors kept of 300", len(ancestry))
	}
	for i := range ancestry {
		if pid := compact(t, at(got, "evidences.0.process.ancestry."+itoa(i)+".pid")); pid != itoa(2000+i) {
			t.Fatalf("ancestor %d is %s, want the nearest first", i, pid)
		}
	}
	expect(t, got, map[string]string{
		"unmapped.lineage_left_out":              itoa(300 - len(ancestry)),
		"evidences.0.process.parent_process.pid": "2000",
	})
}

// The path of a program that ran before the sensor comes from /proc, and can
// be much longer than what the kernel programs keep.
func TestAnAlertWithALongPathFitsInOneRecordOfTheJournal(t *testing.T) {
	a := subject(detect.DirectShell)
	long := "/" + strings.Repeat("\x1b", 4094)
	a.Filename, a.ExePath = "", long
	a.Lineage[0].ExePath, a.Lineage[1].ExePath = long, long
	line := lineOf(t, a)
	if n := len(line); n >= journalLine {
		t.Errorf("the line has %d bytes", n)
	}
	valid(t, line)
}

// A loss has nothing that can be left out, and nothing in it is long.
func TestALossIsNeverMadeShorter(t *testing.T) {
	var doc document
	if doc.Ancestors() != 0 || doc.Relays() != 0 {
		t.Errorf("a document with no evidence has %d ancestors and %d relays", doc.Ancestors(), doc.Relays())
	}
}
