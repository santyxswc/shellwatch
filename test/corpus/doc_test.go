/*
 * @file doc_test.go
 * @brief Keeps the table of techniques in the documentation equal to what the scripts of the corpus declare.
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

// update rewrites the table in the documentation instead of checking it:
// go test ./test/corpus/ -run TestDocumentedTableIsCurrent -update
var update = flag.Bool("update", false, "rewrite the table of techniques in docs/corpus.md")

// The table sits between these two lines of the document.
const (
	tableBegin = "<!-- corpus:begin -->\n"
	tableEnd   = "<!-- corpus:end -->\n"
)

func TestDocumentedTableIsCurrent(t *testing.T) {
	list, err := All()
	if err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join("..", "..", "docs", "corpus.md")
	data, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	begin, end := strings.Index(text, tableBegin), strings.Index(text, tableEnd)
	if begin < 0 || end < begin {
		t.Fatalf("%s has no table between %q and %q", doc, strings.TrimSpace(tableBegin), strings.TrimSpace(tableEnd))
	}
	begin += len(tableBegin)

	want := Table(list)
	if text[begin:end] == want {
		return
	}
	if !*update {
		t.Fatalf("the table in %s is not what the scripts declare; run: go test ./test/corpus/ -run TestDocumentedTableIsCurrent -update", doc)
	}
	if err := os.WriteFile(doc, []byte(text[:begin]+want+text[end:]), 0o644); err != nil { //nolint:gosec // a document of the repository
		t.Fatal(err)
	}
}
