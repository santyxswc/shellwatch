/*
 * @file shorten_test.go
 * @brief Tests of which part of a line that is too long is left out, and how much of it.
 * @author Santiago Caicedo
 */

package ecs

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
)

// lineOf returns the line of an alert.
func lineOf(t *testing.T, a detect.Alert) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := NewWriter(&buf, origin()).Alert(a); err != nil {
		t.Fatalf("Alert: %v", err)
	}
	return buf.Bytes()
}

// sized returns an alert with that many ancestors, all of the same size, whose
// whole line has that many bytes. The control group takes up what is missing.
func sized(t *testing.T, ancestors, length int) detect.Alert {
	t.Helper()
	a := subject(detect.DirectShell)
	a.Lineage = nil
	for i := range ancestors {
		a.Lineage = append(a.Lineage, detect.Ancestor{
			Key: key(uint32(1000 + i)), Comm: "bash", ExePath: "/" + strings.Repeat("p", 200),
		})
	}
	a.Cgroup = "/"
	pad := length - len(lineOf(t, a))
	if pad < 0 {
		t.Fatalf("test bug: the alert does not fit in %d bytes", length)
	}
	a.Cgroup += strings.Repeat("g", pad)
	return a
}

func TestHowManyAncestorsALineLosesToFit(t *testing.T) {
	const ancestors = 40
	// What one more ancestor adds to a line.
	two := sized(t, 1, 4096)
	two.Lineage = append(two.Lineage, sized(t, 2, 4096).Lineage[1])
	each := len(lineOf(t, two)) - 4096

	tests := []struct {
		over, left int
	}{
		{over: -1},
		{over: 0},
		{over: 1, left: 1},
		{over: each, left: 1},
		{over: each + 1, left: 2},
		{over: 10*each - 7, left: 10},
		// The subject stays, however long the line is.
		{over: 1000 * each, left: ancestors - 1},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%d bytes over", tt.over), func(t *testing.T) {
			// An alert at the limit, with a control group made shorter or longer.
			a := sized(t, ancestors, maxLine)
			if tt.over < 0 {
				a.Cgroup = a.Cgroup[:len(a.Cgroup)+tt.over]
			} else {
				a.Cgroup += strings.Repeat("g", tt.over)
			}
			line := lineOf(t, a)
			got := decode(t, line)
			kept, _ := at(got, "shellwatch.lineage").([]any)
			want := "null"
			if tt.left > 0 {
				want = fmt.Sprint(tt.left)
			}
			expect(t, got, map[string]string{"shellwatch.lineage_left_out": want, "process.pid": "42"})
			if len(kept) != ancestors-tt.left {
				t.Fatalf("%d ancestors kept, want %d", len(kept), ancestors-tt.left)
			}
			if first, _ := kept[0].(map[string]any); compact(t, first["pid"]) != "1000" {
				t.Errorf("the first one kept is %v, want the subject", first["pid"])
			}
			// The field that says how many are left out is not counted by
			// what makes room: it may go over by its own length.
			const note = len(`"lineage_left_out":99,`)
			if tt.left < ancestors-1 && len(line) > maxLine+note {
				t.Errorf("the line has %d bytes, over %d", len(line), maxLine+note)
			}
		})
	}
}

func TestALineWithNothingToLeaveOutIsWrittenWhole(t *testing.T) {
	for name, ancestors := range map[string]int{"no lineage": 0, "the subject alone": 1} {
		t.Run(name, func(t *testing.T) {
			a := sized(t, ancestors, maxLine)
			a.Cgroup += "g"
			line := lineOf(t, a)
			if len(line) != maxLine+1 {
				t.Errorf("the line has %d bytes, want %d", len(line), maxLine+1)
			}
			expect(t, decode(t, line), map[string]string{"shellwatch.lineage_left_out": "null"})
		})
	}
}

// The watched system chooses how many processes hold the other end of a pipe,
// and so how many relays an alert has.
func TestAnAlertWithManyRelaysFitsInOneRecordOfTheJournal(t *testing.T) {
	a := relayedShell()
	for i := range 300 {
		r := a.Relays[0]
		r.Key = key(uint32(2000 + i))
		a.Relays = append(a.Relays, r)
	}
	if n := len(lineOf(t, a)); n >= journalLine {
		t.Errorf("the line has %d bytes", n)
	}
}

// The path of a program that ran before the sensor comes from /proc, and can
// be much longer than what the kernel programs keep.
func TestAnAlertWithALongPathFitsInOneRecordOfTheJournal(t *testing.T) {
	a := subject(detect.DirectShell)
	long := "/" + strings.Repeat("\x1b", 4094)
	a.Filename, a.ExePath = "", long
	a.Lineage[0].ExePath, a.Lineage[1].ExePath = long, long
	if n := len(lineOf(t, a)); n >= journalLine {
		t.Errorf("the line has %d bytes", n)
	}
}
