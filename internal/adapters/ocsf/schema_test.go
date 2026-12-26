/*
 * @file schema_test.go
 * @brief Checks every document that the writer makes against the pinned JSON Schema of its class in OCSF 1.10.0.
 * @author Santiago Caicedo
 */

package ocsf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// schemaFiles are the pinned schemas, by the number of the class.
var schemaFiles = map[string]string{
	"2004": "testdata/detection_finding-" + SchemaVersion + ".schema.json",
	"6008": "testdata/application_error-" + SchemaVersion + ".schema.json",
}

// schema is a JSON Schema, read as far as the pinned files use the language:
// the types, the lists of values, what an object must and may have, and the
// references inside the file.
type schema struct {
	root map[string]any
}

// readJSON reads a file of JSON, keeping the numbers as they are written.
func readJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

// schemaOf returns the pinned schema of the class of a document.
func schemaOf(t *testing.T, doc map[string]any) schema {
	t.Helper()
	name, ok := schemaFiles[fmt.Sprint(doc["class_uid"])]
	if !ok {
		t.Fatalf("no pinned schema for class %v", doc["class_uid"])
	}
	if loaded[name] == nil {
		loaded[name] = readJSON(t, name)
	}
	return schema{root: loaded[name]}
}

// loaded are the schemas that were read already.
var loaded = map[string]map[string]any{}

// unknownWords returns the words of the schema language in a node, and in all
// under it, that check does not know. With one of them a document could break
// a rule of the schema and still pass.
func unknownWords(node map[string]any, at string) []string {
	var out []string
	inside := func(value any, where string) {
		if child, ok := value.(map[string]any); ok {
			out = append(out, unknownWords(child, where)...)
		}
	}
	for word, value := range node {
		where := at + "/" + word
		switch word {
		case "$id", "$schema", "title", "type", "enum", "const", "required", "$ref":
		case "properties", "$defs":
			for name, child := range value.(map[string]any) {
				inside(child, where+"/"+name)
			}
		case "items", "not", "additionalProperties":
			inside(value, where)
		case "anyOf", "oneOf":
			for i, child := range value.([]any) {
				inside(child, fmt.Sprintf("%s/%d", where, i))
			}
		default:
			out = append(out, where)
		}
	}
	return out
}

// check returns what in a value breaks a node of the schema, each with the
// place where it is.
func (s schema) check(node map[string]any, value any, at string) []string {
	var out []string
	fail := func(format string, args ...any) {
		out = append(out, at+": "+fmt.Sprintf(format, args...))
	}
	if ref, ok := node["$ref"].(string); ok {
		name, local := strings.CutPrefix(ref, "#/$defs/")
		target, found := s.root["$defs"].(map[string]any)[name].(map[string]any)
		if !local || !found {
			return []string{at + ": the schema refers to " + ref + ", which is not in it"}
		}
		out = append(out, s.check(target, value, at)...)
	}
	if want, ok := node["type"].(string); ok && !isOfType(value, want) {
		fail("%s is not of type %s", show(value), want)
		return out
	}
	if list, ok := node["enum"].([]any); ok && !slices.ContainsFunc(list, func(v any) bool { return show(v) == show(value) }) {
		fail("%s is not one of %s", show(value), show(list))
	}
	if want, ok := node["const"]; ok && show(want) != show(value) {
		fail("%s is not %s", show(value), show(want))
	}
	if object, ok := value.(map[string]any); ok {
		for _, name := range listed(node["required"]) {
			if _, has := object[name]; !has {
				fail("%s is required", name)
			}
		}
		known, _ := node["properties"].(map[string]any)
		for name, inside := range object {
			if child, ok := known[name].(map[string]any); ok {
				out = append(out, s.check(child, inside, at+"."+name)...)
			} else if node["additionalProperties"] == false {
				fail("%s is not an attribute of the schema", name)
			}
		}
	}
	if list, ok := value.([]any); ok {
		if items, ok := node["items"].(map[string]any); ok {
			for i, inside := range list {
				out = append(out, s.check(items, inside, fmt.Sprintf("%s.%d", at, i))...)
			}
		}
	}
	for _, word := range []string{"anyOf", "oneOf"} {
		choices, ok := node[word].([]any)
		if !ok {
			continue
		}
		met := 0
		for _, choice := range choices {
			if len(s.check(choice.(map[string]any), value, at)) == 0 {
				met++
			}
		}
		if met == 0 || (word == "oneOf" && met != 1) {
			fail("meets %d of %s %s", met, word, show(choices))
		}
	}
	if not, ok := node["not"].(map[string]any); ok && len(s.check(not, value, at)) == 0 {
		fail("is %s, which the schema forbids", show(not))
	}
	return out
}

// isOfType says whether a value read from JSON is of a type of the schema
// language.
func isOfType(value any, name string) bool {
	switch v := value.(type) {
	case string:
		return name == "string"
	case bool:
		return name == "boolean"
	case json.Number:
		return name == "number" || (name == "integer" && !strings.ContainsAny(v.String(), ".eE"))
	case map[string]any:
		return name == "object"
	case []any:
		return name == "array"
	default:
		return false
	}
}

// listed returns a list of the schema as strings. One that is not there is
// empty.
func listed(list any) []string {
	var out []string
	values, _ := list.([]any)
	for _, v := range values {
		out = append(out, v.(string))
	}
	return out
}

// show writes a value as JSON, to compare it and to say what it was.
func show(value any) string {
	out, _ := json.Marshal(value)
	return string(out)
}

// datetime is the form that the schema asks of a time written as text. The
// JSON Schema does not carry it: it is in the data types of the schema, at
// https://schema.ocsf.io/api/1.10.0/data_types.
var datetime = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?([Zz]|[\+-]\d{2}:\d{2})?$`)

// broken returns what in a document is against the schema: against the pinned
// JSON Schema of its class, and against the rules of the schema that a JSON
// Schema does not say.
func broken(t *testing.T, doc map[string]any) []string {
	t.Helper()
	if _, ok := schemaFiles[fmt.Sprint(doc["class_uid"])]; !ok {
		return []string{fmt.Sprintf("class_uid is %v, which is not a class that the writer writes", doc["class_uid"])}
	}
	s := schemaOf(t, doc)
	out := s.check(s.root, doc, "")
	number := func(name string) int64 {
		n, _ := at(doc, name).(json.Number)
		v, _ := n.Int64()
		return v
	}
	if got, want := number("type_uid"), number("class_uid")*100+number("activity_id"); got != want {
		out = append(out, fmt.Sprintf("type_uid is %d, and the class and the activity make %d", got, want))
	}
	// What the sensor did with what it saw is of a profile, and a document
	// names the profiles that it uses.
	acted := at(doc, "action_id") != nil || at(doc, "disposition_id") != nil
	if named := slices.Contains(listed(at(doc, "metadata.profiles")), profileControl); acted != named {
		out = append(out, fmt.Sprintf("the document says what was done with the activity: %v, and names the profile %s: %v", acted, profileControl, named))
	}
	if at(doc, "metadata.version") != SchemaVersion {
		out = append(out, fmt.Sprintf("metadata.version is %v", at(doc, "metadata.version")))
	}
	// A time is in milliseconds: one of these years has thirteen digits.
	if ms := number("time"); ms < 1e12 || ms >= 1e13 {
		out = append(out, fmt.Sprintf("time is %d, which is not in milliseconds", ms))
	}
	for _, name := range []string{"time_dt", "evidences.0.process.created_time_dt"} {
		if text, ok := at(doc, name).(string); ok && !datetime.MatchString(text) {
			out = append(out, fmt.Sprintf("%s is %q", name, text))
		}
	}
	return out
}

// valid fails the test unless the output is one line of printable ASCII that
// is a document of the schema, and returns the document.
func valid(t *testing.T, line []byte) map[string]any {
	t.Helper()
	doc := decode(t, line)
	for _, problem := range broken(t, doc) {
		t.Errorf("against OCSF %s: %s", SchemaVersion, problem)
	}
	return doc
}

func TestThePinnedSchemasUseOnlyWhatTheCheckKnows(t *testing.T) {
	for class, name := range schemaFiles {
		root := readJSON(t, name)
		if words := unknownWords(root, ""); len(words) != 0 {
			t.Errorf("%s has words that the check does not know: %v", name, words)
		}
		properties, _ := root["properties"].(map[string]any)
		classUID, _ := properties["class_uid"].(map[string]any)
		if got := show(classUID["const"]); got != class {
			t.Errorf("%s is the schema of class %s, want %s", name, got, class)
		}
		// The profiles that the writer names are the ones that the copy was
		// made with: they are what puts these attributes in the class.
		for _, attribute := range []string{"actor", "device", "time_dt"} {
			if _, ok := properties[attribute]; !ok {
				t.Errorf("%s has no %s: it was not made with the profiles host and datetime", name, attribute)
			}
		}
		// Only a finding can say that an execution was refused.
		if _, ok := properties["disposition_id"]; ok != (class == "2004") {
			t.Errorf("%s has disposition_id: %v; only the finding is made with the profile %s", name, ok, profileControl)
		}
	}
}

// documents returns the lines of alerts of every rule, of every kind that the
// writer treats in a way of its own, and of a loss.
func documents(t *testing.T) map[string][]byte {
	t.Helper()
	alerts := map[string]detect.Alert{
		"truncated": truncated(), "longest": longest(64), "hostile": filled(hostile),
	}
	for _, a := range everyRule() {
		alerts[string(a.Rule)] = a
	}
	for _, change := range []detect.Change{detect.Escalated, detect.Repeated, detect.Located} {
		a := directShell()
		a.Change, a.Times = change, 10
		alerts[change.String()] = a
	}
	alerts["a refusal that opens"] = refusedShell()
	later := refusedShell()
	later.Change, later.Refusals = detect.Refused, 3
	later.Refused.Filename, later.Refused.ByFile, later.Refused.ByAsker = "./id", false, true
	alerts["a refusal of a file without a whole path"] = later
	for _, severity := range []detect.Severity{detect.SeverityLow, detect.SeverityMedium, detect.SeverityHigh, detect.SeverityCritical} {
		a := subject(detect.DirectShell)
		a.Severity = severity
		alerts[severity.String()] = a
	}
	bare := subject(detect.Rule("X9"))
	bare.Process.Parent, bare.Lineage, bare.Args, bare.Filename, bare.Container = domain.ProcKey{}, nil, nil, "", ""
	alerts["bare"] = bare
	unnamed := foreignCode()
	unnamed.Code.Path = ""
	alerts["a file without a path"] = unnamed

	out := map[string][]byte{}
	for _, from := range []struct {
		name   string
		origin Origin
	}{{"run", origin()}, {"replay", Origin{Version: "1.2.3"}}, {"no hostname", Origin{BootID: "boot"}}} {
		for name, a := range alerts {
			var buf bytes.Buffer
			if err := NewWriter(&buf, from.origin).Alert(a); err != nil {
				t.Fatalf("Alert: %v", err)
			}
			out[from.name+" "+name] = buf.Bytes()
		}
		var buf bytes.Buffer
		if err := NewWriter(&buf, from.origin).Emit(lossEv()); err != nil {
			t.Fatalf("Emit: %v", err)
		}
		out[from.name+" loss"] = buf.Bytes()
	}
	return out
}

func TestEveryDocumentIsOneOfTheSchema(t *testing.T) {
	for name, line := range documents(t) {
		t.Run(name, func(t *testing.T) {
			valid(t, line)
		})
	}
}

// The check has to find what is wrong, or a document that passes it says
// nothing. Each change breaks one rule of the schema.
func TestTheCheckRefusesWhatTheSchemaForbids(t *testing.T) {
	set := func(name string, value any) func(map[string]any) {
		return func(doc map[string]any) {
			parent, last, found := cutLast(name)
			switch inside := at(doc, parent).(type) {
			case []any:
				inside[0] = value
			case map[string]any:
				inside[last] = value
			default:
				if found {
					panic("test bug: nothing at " + parent)
				}
				doc[last] = value
			}
		}
	}
	remove := func(name string) func(map[string]any) {
		return func(doc map[string]any) {
			parent, last, found := cutLast(name)
			if !found {
				delete(doc, last)
				return
			}
			delete(at(doc, parent).(map[string]any), last)
		}
	}
	tests := []struct {
		name   string
		change func(map[string]any)
		want   string
	}{
		{name: "an attribute of the class is missing", change: remove("severity_id"), want: "severity_id is required"},
		{name: "an attribute of an object is missing", change: remove("finding_info.uid"), want: ".finding_info: uid is required"},
		{name: "a name that the schema does not have", change: set("evidences.0.process.executable", "/bin/sh"),
			want: ".evidences.0.process: executable is not an attribute of the schema"},
		{name: "a name of the sensor outside unmapped", change: set("metadata.incident", json.Number("1")),
			want: ".metadata: incident is not an attribute of the schema"},
		{name: "a number that the list does not have", change: set("severity_id", json.Number("7")), want: ".severity_id: 7 is not one of"},
		{name: "another class", change: set("class_uid", json.Number("2005")), want: "class_uid is 2005"},
		{name: "the name of another class", change: set("category_uid", json.Number("6")), want: ".category_uid: 6 is not 2"},
		{name: "text where a number goes", change: set("time", "2026-01-02T03:04:05Z"), want: "is not of type integer"},
		{name: "a number with a fraction", change: set("time", json.Number("1.5")), want: ".time: 1.5 is not of type integer"},
		{name: "one thing where a list goes", change: set("finding_info.attacks", map[string]any{}), want: "is not of type array"},
		{name: "a process with nothing that names it", change: set("evidences.0.process", map[string]any{"name": "bash"}),
			want: ".evidences.0.process: meets 0 of anyOf"},
		{name: "an evidence with nothing in it", change: set("evidences.0", map[string]any{"name": "subject"}),
			want: ".evidences.0: meets 0 of anyOf"},
		{name: "a type that is not of the class and the activity", change: set("type_uid", json.Number("200403")),
			want: "type_uid is 200403"},
		{name: "a time in seconds", change: set("time", json.Number("1767323045")), want: "not in milliseconds"},
		{name: "a time as text in another form", change: set("time_dt", "02/01/2026 03:04"), want: "time_dt is"},
		{name: "another version", change: set("metadata.version", "1.0.0"), want: "metadata.version is 1.0.0"},
		{name: "what was done, without its profile", change: set("disposition_id", json.Number("2")), want: "names the profile security_control: false"},
		{name: "a disposition that the list does not have", change: set("disposition_id", json.Number("28")), want: ".disposition_id: 28 is not one of"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := written(t, origin(), directShell())
			if problems := broken(t, doc); len(problems) != 0 {
				t.Fatalf("test bug: the document is not valid before the change: %v", problems)
			}
			tt.change(doc)
			problems := broken(t, doc)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tt.want) }) {
				t.Errorf("the check found %q, want something with %q", problems, tt.want)
			}
		})
	}
}

// cutLast returns the dotted name of what an attribute is in, and its own
// name.
func cutLast(name string) (parent, last string, found bool) {
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return "", name, false
	}
	return name[:i], name[i+1:], true
}

// The schema has a rule for a list with one of each: the check has to count.
func TestTheCheckCountsWhenExactlyOneIsAsked(t *testing.T) {
	s := schema{root: map[string]any{}}
	node := map[string]any{"oneOf": []any{
		map[string]any{"required": []any{"a"}, "not": map[string]any{"required": []any{"b"}}},
		map[string]any{"required": []any{"b"}, "not": map[string]any{"required": []any{"a"}}},
	}}
	for value, want := range map[string]bool{`{"a":1}`: true, `{"b":1}`: true, `{"a":1,"b":1}`: false, `{}`: false} {
		var object map[string]any
		if err := json.Unmarshal([]byte(value), &object); err != nil {
			t.Fatal(err)
		}
		if got := len(s.check(node, object, "")) == 0; got != want {
			t.Errorf("%s passes: %v, want %v", value, got, want)
		}
	}
}
