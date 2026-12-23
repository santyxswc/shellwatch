/*
 * @file schema_test.go
 * @brief Keeps what is published about the file of exceptions in step with the loader: the JSON Schema and the
 *        example must describe exactly the fields and the limits the loader accepts.
 * @author Santiago Caicedo
 */

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// repoFile reads a file given by its path from the root of the repository.
func repoFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// yamlFields returns the names the fields of a struct have in YAML, sorted.
func yamlFields(v any) []string {
	typ := reflect.TypeOf(v)
	names := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("yaml"), ",")
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// keys returns the keys of a JSON object, sorted.
func keys(object map[string]json.RawMessage) []string {
	names := make([]string, 0, len(object))
	for name := range object {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// publishedSchema is the part of the JSON Schema that the test reads.
type publishedSchema struct {
	Required   []string `json:"required"`
	Properties struct {
		Version struct {
			Const int `json:"const"`
		} `json:"version"`
		Exceptions struct {
			MaxItems int `json:"maxItems"`
		} `json:"exceptions"`
	} `json:"properties"`
	Defs struct {
		Exception struct {
			Required   []string                   `json:"required"`
			Properties map[string]json.RawMessage `json:"properties"`
		} `json:"exception"`
	} `json:"$defs"`
}

func TestSchemaDescribesWhatTheLoaderAccepts(t *testing.T) {
	raw := repoFile(t, "docs/exceptions.schema.json")
	var schema publishedSchema
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	var top struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}

	if got, want := keys(top.Properties), yamlFields(exceptionsFile{}); !reflect.DeepEqual(got, want) {
		t.Errorf("fields of the document: the schema has %v, the loader reads %v", got, want)
	}
	if got, want := keys(schema.Defs.Exception.Properties), yamlFields(exceptionEntry{}); !reflect.DeepEqual(got, want) {
		t.Errorf("fields of an exception: the schema has %v, the loader reads %v", got, want)
	}
	if schema.Properties.Version.Const != ExceptionsVersion {
		t.Errorf("version: the schema says %d, the loader wants %d", schema.Properties.Version.Const, ExceptionsVersion)
	}
	if schema.Properties.Exceptions.MaxItems != maxExceptions {
		t.Errorf("number of exceptions: the schema allows %d, the loader %d", schema.Properties.Exceptions.MaxItems, maxExceptions)
	}
	if want := []string{"id", "rule", "reason", "executable"}; !reflect.DeepEqual(schema.Defs.Exception.Required, want) {
		t.Errorf("required fields of an exception = %v, want %v", schema.Defs.Exception.Required, want)
	}

	var id struct {
		Pattern string `json:"pattern"`
	}
	if err := json.Unmarshal(schema.Defs.Exception.Properties["id"], &id); err != nil {
		t.Fatal(err)
	}
	if id.Pattern != idPattern.String() {
		t.Errorf("id: the schema says %q, the loader checks %q", id.Pattern, idPattern)
	}

	var reason struct {
		MaxLength int `json:"maxLength"`
	}
	if err := json.Unmarshal(schema.Defs.Exception.Properties["reason"], &reason); err != nil {
		t.Fatal(err)
	}
	if reason.MaxLength != maxReasonLen {
		t.Errorf("reason: the schema allows %d, the loader %d", reason.MaxLength, maxReasonLen)
	}

	var rule struct {
		Enum []string `json:"enum"`
	}
	if err := json.Unmarshal(schema.Defs.Exception.Properties["rule"], &rule); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, name := range rule.Enum {
		if detect.Rule(name).Info().Name == "" {
			t.Errorf("rule %q is in the schema and the sensor does not know it", name)
		}
		found = found || detect.Rule(name) == detect.DirectShell
	}
	if !found {
		t.Errorf("rule %q is missing from the schema: %v", detect.DirectShell, rule.Enum)
	}
}

func TestPublishedExampleLoads(t *testing.T) {
	doc, err := parseExceptions(repoFile(t, "examples/exceptions.yaml"))
	if err != nil {
		t.Fatalf("the example does not parse: %v", err)
	}
	if len(doc.Exceptions) == 0 {
		t.Fatal("the example has no exceptions")
	}
	// Every program the example names stands for a file that root owns.
	inode := uint64(0)
	everythingExists := func(string) (Identity, error) {
		inode++
		return Identity{File: domain.FileID{Dev: 1, Ino: inode}, Mode: modeRegular | 0o755}, nil
	}
	list := make([]detect.Exception, 0, len(doc.Exceptions))
	for i := range doc.Exceptions {
		ex, skipped, err := doc.Exceptions[i].build(everythingExists)
		if err != nil || skipped != "" {
			t.Fatalf("exception %q of the example: err = %v, skipped = %q", doc.Exceptions[i].ID, err, skipped)
		}
		list = append(list, ex)
	}
	if _, err := detect.NewExceptions(list); err != nil {
		t.Errorf("the example is refused: %v", err)
	}
}
