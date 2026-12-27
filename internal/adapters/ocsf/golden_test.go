/*
 * @file golden_test.go
 * @brief Compares one alert of each rule, one about a refusal and a loss with documents that were reviewed, and checks those against the schema.
 * @author Santiago Caicedo
 */

package ocsf

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

// update makes the reviewed documents again from what the writer writes now.
var update = flag.Bool("update", false, "write the documents of testdata/golden again")

// replays are the alerts of the recordings of the repository in this form,
// which the tests of the command compare with what it prints.
const replays = "../../../test/replays/*.ocsf.jsonl"

// indented returns a line as a document that can be read.
func indented(t *testing.T, line []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := json.Indent(&out, line, "", "  "); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// reviewed returns the lines whose documents are kept, by the name of the
// file of each: one alert of every rule and one about an execution that was
// refused, from a machine and a run of which everything is known, and a loss.
func reviewed(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, a := range everyRule() {
		var buf bytes.Buffer
		if err := NewWriter(&buf, origin()).Alert(a); err != nil {
			t.Fatalf("Alert: %v", err)
		}
		out[string(a.Rule)+".json"] = buf.Bytes()
	}
	var refused bytes.Buffer
	if err := NewWriter(&refused, origin()).Alert(refusedShell()); err != nil {
		t.Fatalf("Alert: %v", err)
	}
	out["refused.json"] = refused.Bytes()
	var buf bytes.Buffer
	if err := NewWriter(&buf, origin()).Emit(lossEv()); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	out["loss.json"] = buf.Bytes()
	return out
}

func TestTheDocumentsAreTheReviewedOnes(t *testing.T) {
	lines := reviewed(t)
	if len(lines) != 13 {
		t.Fatalf("%d documents, want one of each of the eleven rules, a refusal and a loss", len(lines))
	}
	for name, line := range lines {
		t.Run(name, func(t *testing.T) {
			file, got := filepath.Join("testdata", "golden", name), indented(t, line)
			if *update {
				if err := os.WriteFile(file, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("the writer writes\n%s\nand %s has\n%s", got, file, want)
			}
		})
	}
}

// The files are checked as they are on disk, and not only what the writer
// writes now: one that was changed by hand has to be of the schema too.
func TestTheReviewedDocumentsAreOfTheSchema(t *testing.T) {
	files, err := filepath.Glob("testdata/golden/*.json")
	if err != nil || len(files) != 13 {
		t.Fatalf("%d documents in testdata/golden, want 13 (%v)", len(files), err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var line bytes.Buffer
			if err := json.Compact(&line, data); err != nil {
				t.Fatal(err)
			}
			line.WriteByte('\n')
			valid(t, line.Bytes())
		})
	}
}

func TestTheAlertsOfTheRecordingsAreOfTheSchema(t *testing.T) {
	files, err := filepath.Glob(replays)
	if err != nil || len(files) == 0 {
		t.Fatalf("no alerts of recordings at %s (%v)", replays, err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			lines := bytes.SplitAfter(data, []byte("\n"))
			if len(lines) < 2 {
				t.Fatal("the file has no alert")
			}
			for _, line := range lines[:len(lines)-1] {
				valid(t, line)
			}
		})
	}
}
