/*
 * @file doc_test.go
 * @brief Keeps the tables in the documentation equal to what the scripts of the corpus and of the benign suite
 *        declare.
 * @author Santiago Caicedo
 */

package corpus

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// update rewrites the tables in the documentation instead of checking them:
// go test ./test/corpus/ -run TestDocumented -update
var update = flag.Bool("update", false, "rewrite the tables in docs/corpus.md, docs/escalations.md, docs/loads.md, docs/accounts.md and docs/benign.md")

// current checks that the text between two marker lines of a document is the
// table given, or writes it there when asked to update.
func current(t *testing.T, document, marker, want string) {
	t.Helper()
	begin, end := "<!-- "+marker+":begin -->\n", "<!-- "+marker+":end -->\n"
	doc := filepath.Join("..", "..", "docs", document)
	data, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	from, to := strings.Index(text, begin), strings.Index(text, end)
	if from < 0 || to < from {
		t.Fatalf("%s has no table between %q and %q", doc, strings.TrimSpace(begin), strings.TrimSpace(end))
	}
	from += len(begin)

	if text[from:to] == want {
		return
	}
	if !*update {
		t.Fatalf("the table in %s is not what the scripts declare; run: go test ./test/corpus/ -run TestDocumented -update", doc)
	}
	if err := os.WriteFile(doc, []byte(text[:from]+want+text[to:]), 0o644); err != nil { //nolint:gosec // a document of the repository
		t.Fatal(err)
	}
}

func TestDocumentedTableIsCurrent(t *testing.T) {
	list, err := All()
	if err != nil {
		t.Fatal(err)
	}
	current(t, "corpus.md", "corpus", Table(list))
}

func TestDocumentedEscalationsAreCurrent(t *testing.T) {
	list, err := Escalations()
	if err != nil {
		t.Fatal(err)
	}
	current(t, "escalations.md", "escalations", EscalationTable(list))
}

func TestDocumentedLoadsAreCurrent(t *testing.T) {
	list, err := Loads()
	if err != nil {
		t.Fatal(err)
	}
	current(t, "loads.md", "loads", LoadTable(list))
}

func TestDocumentedEditsAreCurrent(t *testing.T) {
	list, err := Edits()
	if err != nil {
		t.Fatal(err)
	}
	current(t, "accounts.md", "accounts", EditTable(list))
}

func TestDocumentedScenariosAreCurrent(t *testing.T) {
	list, err := Scenarios()
	if err != nil {
		t.Fatal(err)
	}
	current(t, "benign.md", "benign", ScenarioTable(list))
}
