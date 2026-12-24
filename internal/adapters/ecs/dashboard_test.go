/*
 * @file dashboard_test.go
 * @brief Tests that the example dashboard asks only for fields that the sensor writes.
 * @author Santiago Caicedo
 */

package ecs

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

const dashboardDir = "../../../examples/dashboard/"

// asked finds the fields that the queries take out of a line, as in
// json v="shellwatch.metrics.events".
var asked = regexp.MustCompile(`[a-z_]+="([a-z_]+(?:\.[a-z_]+)+)"`)

// has reports whether a document has a value at a path.
func has(doc map[string]any, path string) bool {
	var at any = doc
	for _, name := range strings.Split(path, ".") {
		object, ok := at.(map[string]any)
		if !ok {
			return false
		}
		if at, ok = object[name]; !ok {
			return false
		}
	}
	return true
}

func TestTheDashboardAsksForWhatIsWritten(t *testing.T) {
	sample, err := os.ReadFile(dashboardDir + "sample.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var docs []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(sample), []byte("\n")) {
		var doc map[string]any
		if err := json.Unmarshal(line, &doc); err != nil {
			t.Fatal(err)
		}
		docs = append(docs, doc)
	}

	raw, err := os.ReadFile(dashboardDir + "dashboards/shellwatch.json")
	if err != nil {
		t.Fatal(err)
	}
	var board struct {
		Panels []struct {
			Title   string
			Targets []struct{ Expr string }
		}
	}
	if err := json.Unmarshal(raw, &board); err != nil {
		t.Fatal(err)
	}
	fields := 0
	for _, panel := range board.Panels {
		for _, target := range panel.Targets {
			for _, m := range asked.FindAllStringSubmatch(target.Expr, -1) {
				if m[1] == "shellwatch.metrics" || m[1] == "shellwatch.alert" {
					continue // the name of a dataset
				}
				fields++
				found := false
				for _, doc := range docs {
					found = found || has(doc, m[1])
				}
				if !found {
					t.Errorf("panel %q asks for %s, which no line has", panel.Title, m[1])
				}
			}
		}
	}
	if fields < 10 {
		t.Errorf("only %d fields were found in the queries", fields)
	}
}
