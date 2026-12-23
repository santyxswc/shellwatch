/*
 * @file exceptions.go
 * @brief Loads the file of exceptions: strict YAML, checked, with every path turned into the identity of a file.
 * @author Santiago Caicedo
 */

// Package config reads what the operator configures. The files it reads decide
// what the sensor stays silent about, so they are treated as an attack
// surface: who may write them is checked, nothing unknown is accepted in them,
// and what was loaded is named by its hash.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/santyxswc/shellwatch/internal/app/detect"
)

// ExceptionsVersion is the version of the format of the file of exceptions.
const ExceptionsVersion = 1

// Bounds of a file of exceptions.
const (
	maxFileBytes  = 1 << 20
	maxExceptions = 4096
	// maxReasonLen is in characters, as a JSON Schema counts a length.
	maxReasonLen = 500
)

// idPattern is what the id of an exception looks like: it is printed in logs
// and counted in metrics, so it is kept to plain words.
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// exceptionsFile is the document.
type exceptionsFile struct {
	Version    int              `yaml:"version"`
	Exceptions []exceptionEntry `yaml:"exceptions"`
}

// exceptionEntry is one exception as it is written.
type exceptionEntry struct {
	ID           string `yaml:"id"`
	Rule         string `yaml:"rule"`
	Reason       string `yaml:"reason"`
	Executable   string `yaml:"executable"`
	DescendsFrom string `yaml:"descends_from"`
	Cgroup       string `yaml:"cgroup"`
}

// Skipped is an exception that was left out, and why.
type Skipped struct {
	ID  string
	Why string
}

// Exceptions is what a file of exceptions turned into.
type Exceptions struct {
	// Set is what the detection engine asks.
	Set *detect.Exceptions
	// SHA256 is the hash of the bytes of the file, in hexadecimal: what to
	// compare when asking which exceptions a sensor was running with.
	SHA256 string
	// Skipped are the exceptions whose files are not on this machine. They are
	// reported, not fatal: the same file is deployed to machines that do not
	// all have the same programs.
	Skipped []Skipped
}

// Options are the parts of loading that depend on the machine. The zero value
// is what the sensor uses.
type Options struct {
	// Resolve turns a path into the identity of a file. Nil means Resolve.
	Resolve func(path string) (Identity, error)
	// Owners are the users whose file of exceptions is accepted. Nil means
	// root and the user the sensor runs as.
	Owners []uint32
}

// LoadExceptions reads the file of exceptions at path.
//
// The file must be a regular file, not reached through a symbolic link, that
// belongs to root or to the user the sensor runs as and that nobody else may
// write to. Every program it names must exist as a file that only root can
// change: an exception for a program that someone else can replace would let
// them choose what the sensor ignores.
func LoadExceptions(path string, opts Options) (*Exceptions, error) {
	if opts.Resolve == nil {
		opts.Resolve = Resolve
	}
	if opts.Owners == nil {
		opts.Owners = []uint32{0, uint32(os.Geteuid())} //nolint:gosec // a uid is not negative
	}
	data, err := readPrivate(path, opts.Owners)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	out := &Exceptions{SHA256: hex.EncodeToString(sum[:])}

	doc, err := parseExceptions(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var list []detect.Exception
	for i := range doc.Exceptions {
		entry := &doc.Exceptions[i]
		ex, skipped, err := entry.build(opts.Resolve)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%s: exception %d (%q): %w", path, i+1, entry.ID, err)
		case skipped != "":
			out.Skipped = append(out.Skipped, Skipped{ID: entry.ID, Why: skipped})
		default:
			list = append(list, ex)
		}
	}
	if out.Set, err = detect.NewExceptions(list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// parseExceptions decodes the document and checks everything in it that does
// not depend on the machine. It accepts exactly one document with the fields it
// knows and nothing else: a misspelt field is an error, not a setting that
// silently does nothing.
func parseExceptions(data []byte) (*exceptionsFile, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc exceptionsFile
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file holds more than one YAML document")
	}
	switch {
	case doc.Version != ExceptionsVersion:
		return nil, fmt.Errorf("version %d is not supported (want %d)", doc.Version, ExceptionsVersion)
	case len(doc.Exceptions) > maxExceptions:
		return nil, fmt.Errorf("%d exceptions; the limit is %d", len(doc.Exceptions), maxExceptions)
	}
	// Every entry is checked here, before any file is looked for, the ones
	// that will be left out on this machine included.
	seen := make(map[string]int, len(doc.Exceptions))
	for i := range doc.Exceptions {
		entry := &doc.Exceptions[i]
		if err := entry.check(); err != nil {
			return nil, fmt.Errorf("exception %d (%q): %w", i+1, entry.ID, err)
		}
		if first, dup := seen[entry.ID]; dup {
			return nil, fmt.Errorf("exceptions %d and %d have the same id %q", first, i+1, entry.ID)
		}
		seen[entry.ID] = i + 1
	}
	return &doc, nil
}

// check reports what is wrong with an entry as it is written, before any file
// is looked for. It does not depend on the machine, so a file of exceptions is
// right or wrong everywhere at once, whichever programs are installed.
func (e *exceptionEntry) check() error {
	switch {
	case !idPattern.MatchString(e.ID):
		return errors.New("the id must be 1 to 63 lower-case letters, digits, hyphens or underscores, and start with a letter or a digit")
	case detect.Rule(e.Rule).Info().Name == "":
		return fmt.Errorf("there is no rule %q", e.Rule)
	case detect.Rule(e.Rule) == detect.UnexpectedHelper:
		return fmt.Errorf("rule %s takes no exceptions: what the kernel is set up to start is read when the sensor starts, so set it up first", e.Rule)
	}
	if err := checkReason(e.Reason); err != nil {
		return err
	}
	switch {
	case e.Executable == "":
		return errors.New("it names no executable")
	case e.DescendsFrom == "" && e.Cgroup == "":
		return errors.New("it says nothing about where the program runs: give descends_from, cgroup, or both")
	}
	if err := checkPath("executable", e.Executable); err != nil {
		return err
	}
	if e.DescendsFrom != "" {
		if err := checkPath("descends_from", e.DescendsFrom); err != nil {
			return err
		}
	}
	if e.Cgroup != "" {
		return detect.CheckCgroup(e.Cgroup)
	}
	return nil
}

// build turns the paths of an entry that passed check into identities. skipped
// is not empty when a file it names is not on this machine.
func (e *exceptionEntry) build(resolve func(string) (Identity, error)) (ex detect.Exception, skipped string, err error) {
	ex = detect.Exception{ID: e.ID, Rule: detect.Rule(e.Rule), Reason: strings.TrimSpace(e.Reason), Cgroup: e.Cgroup}

	exe, skipped, err := trustedFile("executable", e.Executable, resolve)
	if err != nil || skipped != "" {
		return ex, skipped, err
	}
	ex.Executable = detect.Image{File: exe.File, Path: e.Executable}

	if e.DescendsFrom != "" {
		from, skipped, err := trustedFile("descends_from", e.DescendsFrom, resolve)
		if err != nil || skipped != "" {
			return ex, skipped, err
		}
		ex.DescendsFrom = &detect.Image{File: from.File, Path: e.DescendsFrom}
	}
	return ex, "", nil
}

// checkReason reports what is wrong with the reason of an exception. It is
// shown to people, so it is kept to one line of printable text.
func checkReason(reason string) error {
	trimmed := strings.TrimSpace(reason)
	switch {
	case trimmed == "":
		return errors.New("it gives no reason")
	case utf8.RuneCountInString(trimmed) > maxReasonLen:
		return fmt.Errorf("the reason is %d characters long; the limit is %d", utf8.RuneCountInString(trimmed), maxReasonLen)
	}
	for _, r := range trimmed {
		if !unicode.IsPrint(r) {
			return errors.New("the reason must be one line of printable text")
		}
	}
	return nil
}

// checkPath reports what is wrong with the way a path is written.
func checkPath(field, path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%s %q must be an absolute path in its simplest form", field, path)
	}
	return nil
}

// trustedFile resolves a path named by an exception and checks that it is a
// program only root can change. skipped is not empty when the file does not
// exist.
func trustedFile(field, path string, resolve func(string) (Identity, error)) (id Identity, skipped string, err error) {
	id, err = resolve(path)
	if errors.Is(err, fs.ErrNotExist) {
		return id, fmt.Sprintf("%s %s does not exist here", field, path), nil
	}
	if err != nil {
		return id, "", fmt.Errorf("%s: %w", field, err)
	}
	switch {
	case id.Mode&modeTypeMask != modeRegular:
		return id, "", fmt.Errorf("%s %s is not a regular file", field, path)
	case id.Owner != 0:
		return id, "", fmt.Errorf("%s %s belongs to uid %d, not to root: whoever owns it could choose what the sensor ignores", field, path, id.Owner)
	case id.Mode&groupOrOtherWrite != 0:
		return id, "", fmt.Errorf("%s %s can be written by its group or by everyone (mode %04o)", field, path, id.Mode&0o7777)
	case id.File.IsZero():
		return id, "", fmt.Errorf("%s %s has no identity", field, path)
	}
	return id, "", nil
}
