/*
 * @file alertline_test.go
 * @brief Tests of what the writers of alerts for other tools share: the text, the ids, the paths and the length of a line.
 * @author Santiago Caicedo
 */

package alertline

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

func TestTextIsWrittenInPrintableASCII(t *testing.T) {
	out, err := json.Marshal(Text("a\x1b[2J\u202e\xff"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out), `"a\u001b[2J\u202e\ufffd"`; got != want {
		t.Errorf("text = %s, want %s", got, want)
	}
	if Texts(nil) != nil || len(Texts([]string{"a", "b"})) != 2 {
		t.Error("a list of text has not as many as the strings")
	}
}

func TestTheIDOfAProcessHasTheBootWhenItIsKnown(t *testing.T) {
	key := domain.ProcKey{PID: 42, StartNs: 7}
	if got := (Origin{}).Entity(key); got != "42-7" {
		t.Errorf("without a boot: %s", got)
	}
	if got := (Origin{BootID: "b"}).Entity(key); got != "b-42-7" {
		t.Errorf("with a boot: %s", got)
	}
}

func TestWhichPathIsThatOfTheProgram(t *testing.T) {
	for name, tt := range map[string]struct {
		alert detect.Alert
		want  string
	}{
		"the path that was executed":     {alert: detect.Alert{Filename: "/usr/bin/bash", ExePath: "/other"}, want: "/usr/bin/bash"},
		"a relative path is not one":     {alert: detect.Alert{Filename: "./bash", ExePath: "/usr/bin/bash"}},
		"nor one that did not fit":       {alert: detect.Alert{Filename: "/usr/bin/bash", FilenameTruncated: true}},
		"the image when nothing was run": {alert: detect.Alert{ExePath: "/usr/sbin/sshd"}, want: "/usr/sbin/sshd"},
	} {
		if got := Executable(&tt.alert); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

func TestWhatIsSaidOfAnExecutionThatWasRefused(t *testing.T) {
	if RefusedOf(&detect.Alert{}) != nil {
		t.Error("an alert that refused nothing says that something was refused")
	}
	a := detect.Alert{Refusals: 2, Refused: &domain.Refused{Filename: "/bin/sh", Name: "dash", ByFile: true}}
	out, err := json.Marshal(RefusedOf(&a))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out), `{"file":"/bin/sh","image":"dash","by_file":true,"by_asker":false}`; got != want {
		t.Errorf("refused = %s, want %s", got, want)
	}
	if got := (Origin{}).IncidentOf(&a).Refusals; got != 2 {
		t.Errorf("refusals of the incident = %d, want 2", got)
	}
	for name, tt := range map[string]struct {
		refused domain.Refused
		want    Text
	}{
		"a whole path":             {refused: domain.Refused{Filename: "/bin/sh"}, want: "/bin/sh"},
		"a relative path is none":  {refused: domain.Refused{Filename: "./sh"}},
		"nor one that did not fit": {refused: domain.Refused{Filename: "/bin/sh", FilenameTruncated: true}},
	} {
		if got := RefusedPath(&tt.refused); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

func TestOfALongPathTheEndIsWritten(t *testing.T) {
	if got := Image("/usr/bin/bash"); got != "/usr/bin/bash" {
		t.Errorf("a short path = %q", got)
	}
	long := strings.Repeat("d", 2*MaxImage)
	if got := string(Image(long)); got != ".../"+long[:MaxImage] {
		t.Errorf("a long path has %d bytes: %q", len(got), got)
	}
	if got := Absolute("lib/x.so", true); got != ".../lib/x.so" {
		t.Errorf("a path without its beginning = %q", got)
	}
}

func TestTheCountsAreInAStableOrderAndWithoutTheEmptyOnes(t *testing.T) {
	total, list := ByKind(map[domain.Kind]uint64{domain.KindExit: 5, domain.KindExec: 1, domain.KindFork: 0})
	out, _ := json.Marshal(list)
	if total != 6 || string(out) != `[{"kind":"exec","count":1},{"kind":"exit","count":5}]` {
		t.Errorf("total %d, list %s", total, out)
	}
}

// lists is a document with two lists of items of ten bytes each, and a part
// that cannot be made shorter.
type lists struct {
	Fixed   string   `json:"fixed"`
	Lineage []string `json:"lineage"`
	Hops    []string `json:"relays"`
	dropped []string
}

// item is what one entry of a list takes in a line, with its comma.
const item = `"12345678",`

// Ancestors and Relays say how many of each there are.
func (l *lists) Ancestors() int { return len(l.Lineage) }
func (l *lists) Relays() int    { return len(l.Hops) }

// DropAncestor takes out the last of the lineage.
func (l *lists) DropAncestor() []any {
	last := l.Lineage[len(l.Lineage)-1]
	l.Lineage, l.dropped = l.Lineage[:len(l.Lineage)-1], append(l.dropped, "ancestor")
	return []any{last}
}

// DropRelay takes out the last relay.
func (l *lists) DropRelay() []any {
	last := l.Hops[len(l.Hops)-1]
	l.Hops, l.dropped = l.Hops[:len(l.Hops)-1], append(l.dropped, "relay")
	return []any{last}
}

// listsOf returns a document with that many of each.
func listsOf(ancestors, relays int) *lists {
	out := &lists{}
	for range ancestors {
		out.Lineage = append(out.Lineage, "12345678")
	}
	for range relays {
		out.Hops = append(out.Hops, "12345678")
	}
	return out
}

func TestTheLongerListLosesFirstAndOneOfEachStays(t *testing.T) {
	tests := []struct {
		name               string
		ancestors, relays  int
		bytes              int
		want               string
		keptAnc, keptRelay int
	}{
		{name: "nothing to take out", ancestors: 3, relays: 3, bytes: 0, keptAnc: 3, keptRelay: 3},
		{name: "one byte costs one item", ancestors: 3, relays: 1, bytes: 1, want: "ancestor", keptAnc: 2, keptRelay: 1},
		{name: "as much as one item", ancestors: 3, relays: 1, bytes: len(item), want: "ancestor", keptAnc: 2, keptRelay: 1},
		{name: "a byte more is one more", ancestors: 3, relays: 1, bytes: len(item) + 1, want: "ancestor ancestor", keptAnc: 1, keptRelay: 1},
		{name: "the relays first when they are more", ancestors: 2, relays: 4, bytes: 3 * len(item),
			want: "relay relay ancestor", keptAnc: 1, keptRelay: 2},
		{name: "one of each stays, whatever is asked", ancestors: 3, relays: 3, bytes: 1 << 20,
			want: "ancestor relay ancestor relay", keptAnc: 1, keptRelay: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := listsOf(tt.ancestors, tt.relays)
			if err := Shorten(doc, tt.bytes); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(doc.dropped, " "); got != tt.want || len(doc.Lineage) != tt.keptAnc || len(doc.Hops) != tt.keptRelay {
				t.Errorf("left out %q, kept %d and %d", got, len(doc.Lineage), len(doc.Hops))
			}
		})
	}
}

func TestALineThatIsTooLongIsMadeShorter(t *testing.T) {
	short := listsOf(3, 3)
	line, err := Line(short)
	if err != nil || len(short.dropped) != 0 || !strings.HasSuffix(string(line), "}\n") {
		t.Fatalf("a short line: %q, %v, left out %v", line, err, short.dropped)
	}

	long := listsOf(4000, 10)
	whole, _ := Encode(long)
	line, err = Line(long)
	if err != nil {
		t.Fatal(err)
	}
	if len(whole) <= MaxLine || len(line) > MaxLine {
		t.Errorf("the line had %d bytes and has %d; the limit is %d", len(whole), len(line), MaxLine)
	}
	// No more than what was needed is left out.
	if room := MaxLine - len(line); room >= len(item) {
		t.Errorf("%d bytes are left, and an item takes %d", room, len(item))
	}

	// What cannot be made shorter is written as it is.
	fixed := listsOf(1, 1)
	fixed.Fixed = strings.Repeat("x", MaxLine)
	if line, err = Line(fixed); err != nil || len(line) <= MaxLine {
		t.Errorf("a line of %d bytes, %v", len(line), err)
	}
}

func TestWhatALineSaysOfAnAlert(t *testing.T) {
	a := detect.Alert{Rule: detect.DirectShell, Reasons: []string{"one", "two"}, Process: domain.Process{Key: domain.ProcKey{PID: 42}, Comm: "bash"}}
	if got := Message(&a); got != "direct-shell: bash (pid 42): one; two" {
		t.Errorf("message = %q", got)
	}
	a.Rule = "X9"
	if got := Message(&a); got != "X9: bash (pid 42): one; two" {
		t.Errorf("message of a rule without a name = %q", got)
	}
	if got := LossMessage(&domain.Loss{Lost: map[domain.Kind]uint64{domain.KindExec: 2, domain.KindExit: 3}}); got != "the sensor lost 5 event(s)" {
		t.Errorf("message of a loss = %q", got)
	}
}
