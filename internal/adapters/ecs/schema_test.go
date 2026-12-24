/*
 * @file schema_test.go
 * @brief Tests that the fields that are written are those of the schema, with its types, and those that
 *        docs/alerts.md names.
 * @author Santiago Caicedo
 */

package ecs

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// ownPrefix is where the fields of the sensor are.
const ownPrefix = product + "."

// field is a field of the schema: its type, and whether it is a list.
type field struct {
	kind  string
	array bool
}

// schema reads the list of fields of the schema.
func schema(t *testing.T) map[string]field {
	t.Helper()
	data, err := os.ReadFile("testdata/fields-" + SchemaVersion + ".csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	fields := make(map[string]field, len(rows))
	for _, row := range rows {
		fields[row[0]] = field{kind: row[1], array: row[2] == "array"}
	}
	return fields
}

// samples returns the lines of an alert of each rule, of one with what did not fit, of the longest one and of a loss.
func samples(t *testing.T) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	w := NewWriter(&buf, origin())
	for _, a := range append(everyRule(), truncated(), longest(64)) {
		if err := w.Alert(a); err != nil {
			t.Fatalf("Alert: %v", err)
		}
	}
	if err := w.Emit(lossEv()); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	var out []map[string]any
	for line := range bytes.Lines(buf.Bytes()) {
		out = append(out, decode(t, line))
	}
	return out
}

// flatten calls leaf with the dotted name and the value of every field that is
// not an object. A list of objects is gone into.
func flatten(name string, value any, leaf func(string, any)) {
	switch v := value.(type) {
	case map[string]any:
		for part, inside := range v {
			if name != "" {
				part = name + "." + part
			}
			flatten(part, inside, leaf)
		}
	case []any:
		if len(v) > 0 {
			if _, objects := v[0].(map[string]any); objects {
				for _, inside := range v {
					flatten(name, inside, leaf)
				}
				return
			}
		}
		leaf(name, v)
	default:
		leaf(name, v)
	}
}

// fits reports whether a value is what a field of a type of the schema holds.
func fits(kind string, value any) bool {
	if kind == "long" {
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Int64()
		return err == nil
	}
	s, ok := value.(string)
	if !ok {
		return false
	}
	switch kind {
	case "keyword", "wildcard", "match_only_text":
		return true
	case "date":
		_, err := time.Parse(time.RFC3339Nano, s)
		return err == nil
	case "ip":
		_, err := netip.ParseAddr(s)
		return err == nil
	default:
		return false
	}
}

func TestEveryFieldIsOneOfTheSchemaWithItsType(t *testing.T) {
	fields := schema(t)
	for _, line := range samples(t) {
		rule := compact(t, at(line, "event.code"))
		flatten("", line, func(name string, value any) {
			if strings.HasPrefix(name, ownPrefix) {
				return
			}
			want, known := fields[name]
			if !known {
				t.Errorf("%s: %s is not a field of the schema", rule, name)
				return
			}
			values, isList := value.([]any)
			if isList != want.array {
				t.Errorf("%s: %s written as a list: %t, the schema says %t", rule, name, isList, want.array)
			}
			if !isList {
				values = []any{value}
			}
			for _, v := range values {
				if !fits(want.kind, v) {
					t.Errorf("%s: %s = %v does not fit a %s", rule, name, v, want.kind)
				}
			}
		})
	}
}

// documented returns the names in the first column of the two tables of fields.
func documented(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile("../../../docs/alerts.md")
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile("`([^`]+)`")
	var names []string
	inFields := false
	for line := range strings.Lines(string(data)) {
		if strings.HasPrefix(line, "## ") {
			inFields = strings.HasPrefix(line, "## Fields of ")
		}
		if !inFields || !strings.HasPrefix(line, "| ") {
			continue
		}
		column := strings.Split(line, "|")[1]
		for _, m := range quoted.FindAllStringSubmatch(column, -1) {
			names = append(names, m[1])
		}
	}
	if len(names) < 30 {
		t.Fatalf("only %d names were found in the tables: %v", len(names), names)
	}
	return names
}

// covers reports whether a name of the tables stands for a field. One of the
// sensor stands for what is inside it too: it is an object there.
func covers(name, field string) bool {
	if prefix, ok := strings.CutSuffix(name, "*"); ok {
		return strings.HasPrefix(field, prefix)
	}
	return name == field || strings.HasPrefix(name, ownPrefix) && strings.HasPrefix(field, name+".")
}

// unnamed are the fields that are written and that the tables do not name:
// constants that say nothing about an alert, and event.code, which is only in
// the text that describes rule.id.
var unnamed = []string{"ecs.version", "event.code", "event.module", "rule.ruleset", "threat.framework"}

func TestTheDocumentedFieldsAreThoseThatAreWritten(t *testing.T) {
	seen := map[string]bool{}
	for _, line := range samples(t) {
		flatten("", line, func(name string, _ any) { seen[name] = true })
	}
	fields, names := slices.Sorted(maps.Keys(seen)), documented(t)
	for _, name := range names {
		if !slices.ContainsFunc(fields, func(f string) bool { return covers(name, f) }) {
			t.Errorf("docs/alerts.md names %s, which is not written", name)
		}
	}
	for _, f := range fields {
		named := slices.ContainsFunc(names, func(name string) bool { return covers(name, f) })
		if !named && !slices.Contains(unnamed, f) {
			t.Errorf("%s is written and docs/alerts.md does not name it", f)
		}
	}
	// The list of the unnamed ones holds nothing that it does not have to.
	for _, f := range unnamed {
		if !seen[f] || slices.ContainsFunc(names, func(name string) bool { return covers(name, f) }) {
			t.Errorf("%s does not belong in unnamed", f)
		}
	}
}
