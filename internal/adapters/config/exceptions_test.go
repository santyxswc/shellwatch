//go:build linux

/*
 * @file exceptions_test.go
 * @brief Tests and fuzz target of loading the file of exceptions, with the identities of files made up so that
 *        no root is needed.
 * @author Santiago Caicedo
 */

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// program returns the identity of a program only root can change.
func program(ino uint64) Identity {
	return Identity{File: domain.FileID{Dev: 8, Ino: ino}, Mode: 0o100755}
}

// machine returns the files the fake resolver knows.
func machine() map[string]Identity {
	change := func(f func(*Identity)) Identity {
		id := program(900)
		f(&id)
		return id
	}
	return map[string]Identity{
		"/usr/bin/tool":   program(500),
		"/usr/bin/runner": program(600),
		"/usr/bin/setuid": change(func(id *Identity) { id.Mode = 0o104755 }),
		"/dir":            change(func(id *Identity) { id.Mode = 0o040755 }),
		"/socket":         change(func(id *Identity) { id.Mode = 0o140755 }),
		"/owned":          change(func(id *Identity) { id.Owner = 1000 }),
		"/group":          change(func(id *Identity) { id.Mode = 0o100775 }),
		"/others":         change(func(id *Identity) { id.Mode = 0o100757 }),
		"/nothing":        change(func(id *Identity) { id.File = domain.FileID{} }),
	}
}

// errBroken is what the fake resolver answers for a path it cannot look at.
var errBroken = errors.New("input/output error")

// fakeResolve is a resolver over the made up files. It cannot look at /broken.
func fakeResolve(path string) (Identity, error) {
	if path == "/broken" {
		return Identity{}, &os.PathError{Op: "statx", Path: path, Err: errBroken}
	}
	id, ok := machine()[path]
	if !ok {
		return Identity{}, &os.PathError{Op: "statx", Path: path, Err: fs.ErrNotExist}
	}
	return id, nil
}

// completeFile is a valid file with an exception of each shape.
const completeFile = `# what is expected on this machine
version: 1
exceptions:
  - id: backup-agent
    rule: R1
    reason: "  The backup agent talks to its server.  "
    executable: /usr/bin/tool
    cgroup: /system.slice/backup.service
  - id: ci_runner2
    rule: R1
    reason: |
      Jobs of the runner.
    executable: /usr/bin/setuid
    descends_from: /usr/bin/runner
    cgroup: /ci.slice/*
`

// writeConfig writes a file of exceptions only its owner can write to.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "exceptions.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// load loads a document with the fake resolver.
func load(t *testing.T, content string) (*Exceptions, string, error) {
	t.Helper()
	path := writeConfig(t, content)
	got, err := LoadExceptions(path, Options{Resolve: fakeResolve})
	return got, path, err
}

// entry returns one exception as it is written, with the fields of a valid one
// changed by the given ones. A field set to "" is left out.
func entry(changes map[string]string) string {
	fields := map[string]string{
		"id": "one", "rule": string(detect.DirectShell), "reason": "expected",
		"executable": "/usr/bin/tool", "cgroup": "/a",
	}
	for name, value := range changes {
		fields[name] = value
	}
	var b strings.Builder
	start := "  - "
	for _, name := range []string{"id", "rule", "reason", "executable", "descends_from", "cgroup"} {
		if fields[name] == "" {
			continue
		}
		fmt.Fprintf(&b, "%s%s: %s\n", start, name, fields[name])
		start = "    "
	}
	return b.String()
}

// document returns a file of the given exceptions.
func document(entries ...string) string {
	return "version: 1\nexceptions:\n" + strings.Join(entries, "")
}

// numbered returns a file of n valid exceptions.
func numbered(n int) string {
	entries := make([]string, n)
	for i := range entries {
		entries[i] = entry(map[string]string{"id": fmt.Sprintf("n%d", i)})
	}
	return document(entries...)
}

// builtFromCompleteFile returns what each exception of completeFile turns into.
func builtFromCompleteFile(t *testing.T) []detect.Exception {
	t.Helper()
	doc, err := parseExceptions([]byte(completeFile))
	if err != nil {
		t.Fatalf("parseExceptions: %v", err)
	}
	var list []detect.Exception
	for i := range doc.Exceptions {
		ex, skipped, err := doc.Exceptions[i].build(fakeResolve)
		if err != nil || skipped != "" {
			t.Fatalf("build %d: %q, %v", i, skipped, err)
		}
		list = append(list, ex)
	}
	return list
}

func TestLoadExceptionsReadsACompleteFile(t *testing.T) {
	got, _, err := load(t, completeFile)
	if err != nil {
		t.Fatalf("LoadExceptions: %v", err)
	}
	sum := sha256.Sum256([]byte(completeFile))
	if want := hex.EncodeToString(sum[:]); got.SHA256 != want {
		t.Errorf("SHA256 = %s, want %s", got.SHA256, want)
	}
	if len(got.Skipped) != 0 {
		t.Errorf("Skipped = %v, want none", got.Skipped)
	}
	wantHits := []detect.Hit{{ID: "backup-agent"}, {ID: "ci_runner2"}}
	if hits := got.Set.Hits(); got.Set.Len() != 2 || !reflect.DeepEqual(hits, wantHits) {
		t.Errorf("set of %d with %v, want %v", got.Set.Len(), hits, wantHits)
	}

	// The set does not show what is in it, so the fields are looked at where
	// they are made.
	want := []detect.Exception{
		{
			ID: "backup-agent", Rule: detect.DirectShell, Reason: "The backup agent talks to its server.",
			Executable: detect.Image{File: program(500).File, Path: "/usr/bin/tool"},
			Cgroup:     "/system.slice/backup.service",
		},
		{
			ID: "ci_runner2", Rule: detect.DirectShell, Reason: "Jobs of the runner.",
			Executable:   detect.Image{File: program(900).File, Path: "/usr/bin/setuid"},
			DescendsFrom: &detect.Image{File: program(600).File, Path: "/usr/bin/runner"},
			Cgroup:       "/ci.slice/*",
		},
	}
	if list := builtFromCompleteFile(t); !reflect.DeepEqual(list, want) {
		t.Errorf("exceptions = %+v\nwant       %+v", list, want)
	}
}

func TestLoadExceptionsAcceptsAtTheLimits(t *testing.T) {
	tests := []struct {
		name    string
		content string
		n       int
	}{
		{name: "no list", content: "version: 1\n"},
		{name: "an empty list", content: "version: 1\nexceptions: []\n"},
		{name: "as many as the limit", content: numbered(maxExceptions), n: maxExceptions},
		{name: "an id of 63 characters", content: document(entry(map[string]string{"id": strings.Repeat("a", 63)})), n: 1},
		{name: "an id that starts with a digit", content: document(entry(map[string]string{"id": "1-a_b"})), n: 1},
		{name: "a reason of 500 characters", content: document(entry(map[string]string{"reason": strings.Repeat("a", 500)})), n: 1},
		// The limit counts characters, as the published schema does, not bytes.
		{name: "a reason of 500 characters of several bytes", content: document(entry(map[string]string{"reason": strings.Repeat("€", 500)})), n: 1},
		{name: "a reason outside ASCII", content: document(entry(map[string]string{"reason": "copia de señales"})), n: 1},
		{name: "by lineage only", content: document(entry(map[string]string{"cgroup": "", "descends_from": "/usr/bin/runner"})), n: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, err := load(t, tt.content)
			if err != nil {
				t.Fatalf("LoadExceptions: %v", err)
			}
			if got.Set.Len() != tt.n || len(got.Skipped) != 0 {
				t.Errorf("%d exceptions and %v skipped, want %d", got.Set.Len(), got.Skipped, tt.n)
			}
		})
	}
}

func TestLoadExceptionsLeavesOutProgramsThatAreNotHere(t *testing.T) {
	content := document(
		entry(map[string]string{"id": "gone", "executable": "/usr/bin/gone"}),
		entry(map[string]string{"id": "here"}),
		entry(map[string]string{"id": "orphan", "descends_from": "/usr/bin/absent"}),
	)
	got, _, err := load(t, content)
	if err != nil {
		t.Fatalf("LoadExceptions: %v", err)
	}
	want := []Skipped{
		{ID: "gone", Why: "executable /usr/bin/gone does not exist here"},
		{ID: "orphan", Why: "descends_from /usr/bin/absent does not exist here"},
	}
	if !reflect.DeepEqual(got.Skipped, want) {
		t.Errorf("Skipped = %+v, want %+v", got.Skipped, want)
	}
	if hits := got.Set.Hits(); !reflect.DeepEqual(hits, []detect.Hit{{ID: "here"}}) {
		t.Errorf("Hits() = %v, want the one that is here", hits)
	}
}

// A file of exceptions is right or wrong everywhere at once: what is wrong with
// an entry is an error even on a machine that lacks the program it names, where
// the entry would be left out.
func TestLoadExceptionsChecksTheEntriesItLeavesOut(t *testing.T) {
	gone := func(changes map[string]string) string {
		fields := map[string]string{"id": "gone", "executable": "/usr/bin/gone"}
		for name, value := range changes {
			fields[name] = value
		}
		return entry(fields)
	}
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{name: "a bad control group", content: document(gone(map[string]string{"cgroup": "relative"})),
			want: `exception 1 ("gone"): the control group is not an absolute path`},
		{name: "no place", content: document(gone(map[string]string{"cgroup": ""})),
			want: `exception 1 ("gone"): it says nothing about where the program runs`},
		{name: "a bad path of the ancestor", content: document(gone(map[string]string{"descends_from": "rel"})),
			want: `exception 1 ("gone"): descends_from "rel" must be an absolute path`},
		{name: "an id shared with one that is kept", content: document(gone(map[string]string{"id": "one"}), entry(nil)),
			want: `exceptions 1 and 2 have the same id "one"`},
		// The number is the place in the file, whatever was left out before.
		{name: "a bad entry after one that is left out", content: document(gone(nil), entry(map[string]string{"cgroup": "x"})),
			want: `exception 2 ("one"): the control group is not an absolute path`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, path, err := load(t, tt.content)
			if err == nil || got != nil {
				t.Fatalf("LoadExceptions = %+v, %v, want an error", got, err)
			}
			if !strings.HasPrefix(err.Error(), path+": ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want the path and %q", err, tt.want)
			}
		})
	}
}

func TestLoadExceptionsRefusesTheDocument(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{name: "empty", content: "", want: "the file is empty"},
		{name: "only a comment", content: "# nothing\n", want: "the file is empty"},
		{name: "not YAML", content: "version: [1\n", want: "yaml:"},
		{name: "not a mapping", content: "- 1\n", want: "cannot unmarshal"},
		{name: "unknown top-level field", content: "version: 1\nexception: []\n", want: "field exception not found"},
		{name: "unknown field in an exception", content: document(entry(nil), "    cgroups: /a\n"), want: "field cgroups not found"},
		{name: "a repeated field", content: "version: 1\nversion: 1\n", want: "already defined"},
		{name: "two documents", content: "version: 1\n---\nversion: 1\n", want: "more than one YAML document"},
		{name: "a second document that does not parse", content: "version: 1\n---\n[\n", want: "more than one YAML document"},
		{name: "wrong version", content: "version: 2\n", want: "version 2 is not supported (want 1)"},
		{name: "missing version", content: "exceptions: []\n", want: "version 0 is not supported"},
		{name: "too many exceptions", content: numbered(maxExceptions + 1), want: "4097 exceptions; the limit is 4096"},
		{name: "duplicate ids", content: document(entry(nil), entry(nil)), want: `exceptions 1 and 2 have the same id "one"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, path, err := load(t, tt.content)
			if err == nil || got != nil {
				t.Fatalf("LoadExceptions = %+v, %v, want an error", got, err)
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want the path and %q", err, tt.want)
			}
		})
	}
}

func TestLoadExceptionsRefusesAnEntry(t *testing.T) {
	const badID = "the id must be"
	const badPath = "must be an absolute path in its simplest form"

	tests := []struct {
		name   string
		change map[string]string
		want   string
		is     error
	}{
		{name: "no id", change: map[string]string{"id": ""}, want: badID},
		{name: "an empty id", change: map[string]string{"id": `""`}, want: badID},
		{name: "an id in upper case", change: map[string]string{"id": "One"}, want: badID},
		{name: "an id with a space", change: map[string]string{"id": "one two"}, want: badID},
		{name: "an id of 64 characters", change: map[string]string{"id": strings.Repeat("a", 64)}, want: badID},
		{name: "an id that starts with a hyphen", change: map[string]string{"id": `"-a"`}, want: badID},
		{name: "unknown rule", change: map[string]string{"rule": "nothing"}, want: `there is no rule "nothing"`},
		{name: "no rule", change: map[string]string{"rule": ""}, want: "there is no rule"},
		{name: "no executable", change: map[string]string{"executable": ""}, want: "it names no executable"},
		{name: "no reason", change: map[string]string{"reason": ""}, want: "it gives no reason"},
		{name: "blank reason", change: map[string]string{"reason": `"   "`}, want: "it gives no reason"},
		{name: "a reason of 501 characters", change: map[string]string{"reason": strings.Repeat("a", 501)}, want: "the reason is 501 characters long; the limit is 500"},
		{name: "a reason of 501 characters of several bytes", change: map[string]string{"reason": strings.Repeat("€", 501)}, want: "the reason is 501 characters long"},
		{name: "a reason of two lines", change: map[string]string{"reason": `"a\nb"`}, want: "one line of printable text"},
		{name: "a reason with an escape character", change: map[string]string{"reason": `"a\eb"`}, want: "one line of printable text"},
		{name: "a reason that reorders text", change: map[string]string{"reason": "\"a\\u202eb\""}, want: "one line of printable text"},
		{name: "a relative path", change: map[string]string{"executable": "usr/bin/tool"}, want: badPath},
		{name: "a path with two dots", change: map[string]string{"executable": "/usr/lib/../bin/tool"}, want: badPath},
		{name: "a path with a trailing slash", change: map[string]string{"executable": "/usr/bin/tool/"}, want: badPath},
		{name: "a path with a double slash", change: map[string]string{"executable": "/usr//bin/tool"}, want: badPath},
		{name: "a relative ancestor", change: map[string]string{"descends_from": "runner"}, want: "descends_from \"runner\" must be an absolute path"},
		{name: "a directory", change: map[string]string{"executable": "/dir"}, want: "executable /dir is not a regular file"},
		{name: "a socket", change: map[string]string{"executable": "/socket"}, want: "is not a regular file"},
		{name: "a file not owned by root", change: map[string]string{"executable": "/owned"}, want: "belongs to uid 1000, not to root"},
		{name: "a file its group can write", change: map[string]string{"executable": "/group"}, want: "(mode 0775)"},
		{name: "a file everyone can write", change: map[string]string{"executable": "/others"}, want: "(mode 0757)"},
		{name: "a file without identity", change: map[string]string{"executable": "/nothing"}, want: "has no identity"},
		{name: "an ancestor not owned by root", change: map[string]string{"descends_from": "/owned"}, want: "descends_from /owned belongs to uid 1000"},
		{name: "a path that cannot be looked at", change: map[string]string{"executable": "/broken"}, want: "executable: statx /broken", is: errBroken},
		{name: "an ancestor that cannot be looked at", change: map[string]string{"descends_from": "/broken"}, want: "descends_from: statx /broken", is: errBroken},
		{name: "neither lineage nor cgroup", change: map[string]string{"cgroup": ""}, want: "says nothing about where the program runs"},
		{name: "a bad cgroup pattern", change: map[string]string{"cgroup": "/a/*/b"}, want: `a "*" that is not a final "/*"`},
		{name: "the root cgroup", change: map[string]string{"cgroup": "/*"}, want: "is the root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, path, err := load(t, document(entry(tt.change)))
			if err == nil || got != nil {
				t.Fatalf("LoadExceptions = %+v, %v, want an error", got, err)
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want the path and %q", err, tt.want)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want it to wrap %v", err, tt.is)
			}
		})
	}
}

func TestLoadExceptionsTakesNoExceptionForUnexpectedHelpers(t *testing.T) {
	for _, rule := range []detect.Rule{
		detect.DirectShell, detect.RelayedShell, detect.UnearnedPrivilege, detect.TamperedCredentials,
		detect.ForeignCode, detect.UntrustedProgram,
	} {
		got, _, err := load(t, document(entry(map[string]string{"rule": string(rule)})))
		if err != nil || got.Set.Len() != 1 {
			t.Errorf("an exception for %s = %+v, %v, want it accepted", rule, got, err)
		}
	}

	got, path, err := load(t, document(entry(map[string]string{"rule": string(detect.UnexpectedHelper)})))
	if err == nil || got != nil {
		t.Fatalf("LoadExceptions = %+v, %v, want an error", got, err)
	}
	const want = `exception 1 ("one"): rule P5 takes no exceptions: what the kernel is set up to start is read when`
	if !strings.HasPrefix(err.Error(), path+": ") || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want the path and %q", err, want)
	}
}

func FuzzParseExceptions(f *testing.F) {
	f.Add([]byte(completeFile))
	f.Add([]byte(numbered(3)))
	f.Add([]byte("version: 1\n"))
	f.Add([]byte(document(entry(map[string]string{"executable": "/usr/bin/gone"}))))
	f.Add([]byte(document(entry(map[string]string{"cgroup": "", "descends_from": "/usr/bin/runner"}))))
	f.Add([]byte("a: &a [1]\nversion: *a\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := parseExceptions(data)
		if err != nil {
			return
		}
		var list []detect.Exception
		for i := range doc.Exceptions {
			ex, skipped, err := doc.Exceptions[i].build(fakeResolve)
			if err != nil {
				return
			}
			if skipped == "" {
				list = append(list, ex)
			}
		}
		if _, err := detect.NewExceptions(list); err != nil {
			return
		}
		for i := range list {
			ex := &list[i]
			if !idPattern.MatchString(ex.ID) || strings.TrimSpace(ex.Reason) == "" || ex.Executable.File.IsZero() {
				t.Fatalf("an exception that cannot be judged came out: %+v", ex)
			}
			if ex.Cgroup == "" && (ex.DescendsFrom == nil || ex.DescendsFrom.File.IsZero()) {
				t.Fatalf("an exception that holds everywhere came out: %+v", ex)
			}
		}
	})
}
