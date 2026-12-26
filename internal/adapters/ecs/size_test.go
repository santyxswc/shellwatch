/*
 * @file size_test.go
 * @brief Checks that no alert makes a line that a log service would break in two.
 * @author Santiago Caicedo
 */

package ecs

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// journalLine is where the journal of systemd breaks a line, unless it is set
// up otherwise.
const journalLine = 48 << 10

// TestTheLongestAlertFitsInOneRecordOfTheJournal builds the longest alert that
// whoever is watched can bring about: as many ancestors as are kept, and names
// made of characters that are written as escapes.
func TestTheLongestAlertFitsInOneRecordOfTheJournal(t *testing.T) {
	var line bytes.Buffer
	if err := NewWriter(&line, origin()).Alert(longest(64)); err != nil {
		t.Fatal(err)
	}
	if n := line.Len(); n >= journalLine {
		t.Errorf("the line has %d bytes; the journal breaks one of %d", n, journalLine)
	}
	var got struct {
		Shellwatch struct {
			Lineage []struct {
				PID int `json:"pid"`
			} `json:"lineage"`
			LeftOut int `json:"lineage_left_out"`
		} `json:"shellwatch"`
	}
	if err := json.Unmarshal(line.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	kept, left := got.Shellwatch.Lineage, got.Shellwatch.LeftOut
	if len(kept)+left != 64 || len(kept) < 4 {
		t.Fatalf("%d ancestors are kept and %d left out; there were 64", len(kept), left)
	}
	if kept[0].PID != 1000 {
		t.Errorf("the nearest one is %d; the farthest have to go first", kept[0].PID)
	}
	t.Logf("%d bytes, %d ancestors kept", line.Len(), len(kept))
}

func TestAnAlertThatFitsKeepsAllItsAncestors(t *testing.T) {
	expect(t, written(t, origin(), longest(4)), map[string]string{"shellwatch.lineage_left_out": "null"})
}

// longest returns an alert with everything as long as it can be, and with that
// many processes in its lineage.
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
		a.Lineage = append(a.Lineage, detect.Ancestor{Key: domain.ProcKey{PID: pid, StartNs: ^uint64(0)}, Comm: hostile(15), ExePath: hostile(255)})
	}
	a.Complete = true
	return a
}
