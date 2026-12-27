/*
 * @file exception.go
 * @brief Exceptions: what an operator declared legitimate, by the identity of the executable and where it runs.
 * @author Santiago Caicedo
 */

package detect

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Image identifies an executable file the way the kernel does, by device and
// inode. Path is where the file was when the exception was loaded and is only
// shown: a path can point somewhere else a moment later, and inside another
// mount namespace it can point anywhere.
type Image struct {
	File domain.FileID
	Path string
}

// Exception declares that what a rule finds about one program, in one place,
// is legitimate.
//
// It names the program by identity and never by name: a rule is not silenced
// by calling a program something else, by a link to it under another path or
// by mounting something over it. And the program alone is not enough, since
// the same program can be run by anyone: the exception also says where it is
// expected, by what it descends from, by its control group, or by both.
type Exception struct {
	// ID names the exception in what the sensor reports.
	ID string
	// Rule is the rule the exception applies to.
	Rule Rule
	// Reason says why this is legitimate. An exception without one is a hole
	// nobody can judge later, so it is mandatory.
	Reason string
	// Executable is the file the process must be running.
	Executable Image
	// DescendsFrom, when set, is a file that one of the processes the subject
	// descends from must be running.
	DescendsFrom *Image
	// Cgroup, when set, is the control group the process must be in: a path,
	// or a path followed by "/*" for every group below it.
	Cgroup string
}

// Hit says how many times an exception applied.
type Hit struct {
	ID    string
	Count uint64
}

// Exceptions is a set of exceptions and the number of times each applied. Like
// the engine that asks it, it is not safe for concurrent use.
type Exceptions struct {
	list  []Exception
	byExe map[domain.FileID][]int
	hits  []uint64
}

// below is the end of a control group pattern that stands for every group
// under a path.
const below = "/*"

// NewExceptions checks a list of exceptions and returns the set. A list that
// names nothing is valid and excepts nothing.
func NewExceptions(list []Exception) (*Exceptions, error) {
	x := &Exceptions{
		list:  make([]Exception, len(list)),
		byExe: make(map[domain.FileID][]int),
		hits:  make([]uint64, len(list)),
	}
	seen := make(map[string]bool, len(list))
	for i := range list {
		ex := list[i]
		if err := ex.validate(); err != nil {
			return nil, fmt.Errorf("exception %q: %w", ex.ID, err)
		}
		if seen[ex.ID] {
			return nil, fmt.Errorf("the id %q is used by two exceptions", ex.ID)
		}
		seen[ex.ID] = true
		x.list[i] = ex
		x.byExe[ex.Executable.File] = append(x.byExe[ex.Executable.File], i)
	}
	return x, nil
}

// validate reports what is wrong with an exception.
func (ex *Exception) validate() error {
	switch {
	case ex.ID == "":
		return errors.New("it has no id")
	case ex.Rule.Info().Name == "":
		return fmt.Errorf("there is no rule %q", string(ex.Rule))
	case strings.TrimSpace(ex.Reason) == "":
		return errors.New("it gives no reason")
	case ex.Executable.File.IsZero():
		return errors.New("it names no executable")
	case ex.DescendsFrom == nil && ex.Cgroup == "":
		return errors.New("it says nothing about where the program runs: give what it descends from, its control group, or both")
	case ex.DescendsFrom != nil && ex.DescendsFrom.File.IsZero():
		return errors.New("what the program descends from is not identified")
	}
	if ex.Cgroup != "" {
		return CheckCgroup(ex.Cgroup)
	}
	return nil
}

// CheckCgroup reports what is wrong with a control group pattern. A pattern is
// an absolute path in its simplest form, optionally followed by "/*".
func CheckCgroup(pattern string) error {
	path := strings.TrimSuffix(pattern, below)
	switch {
	case !strings.HasPrefix(pattern, "/"):
		return errors.New("the control group is not an absolute path")
	case path == "" || pattern == "/":
		return errors.New("the control group is the root, which every process is under")
	case strings.Contains(path, "*"):
		return errors.New(`the control group has a "*" that is not a final "/*"`)
	}
	for _, part := range strings.Split(path[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return errors.New("the control group is not a path in its simplest form")
		}
	}
	return nil
}

// Len returns the number of exceptions in the set.
func (x *Exceptions) Len() int {
	if x == nil {
		return 0
	}
	return len(x.list)
}

// Hits returns how many times each exception applied, in the order they were
// given.
func (x *Exceptions) Hits() []Hit {
	if x == nil {
		return nil
	}
	hits := make([]Hit, len(x.list))
	for i := range x.list {
		hits[i] = Hit{ID: x.list[i].ID, Count: x.hits[i]}
	}
	return hits
}

// Files returns the executables that the exceptions for a rule name, each one
// once, in the order they were given. It is what a kernel side that refuses is
// told to let through: there the program alone decides, because where it runs
// is known only here.
func (x *Exceptions) Files(rule Rule) []domain.FileID {
	if x == nil {
		return nil
	}
	var files []domain.FileID
	for i := range x.list {
		if file := x.list[i].Executable.File; x.list[i].Rule == rule && !slices.Contains(files, file) {
			files = append(files, file)
		}
	}
	return files
}

// NamingShells returns the ids of the exceptions for a rule whose executable is
// named like a shell or a script interpreter. A kernel side that lets such a
// file through refuses nothing that it runs, so whoever turns refusing on is
// told about them.
func (x *Exceptions) NamingShells(rule Rule) []string {
	if x == nil {
		return nil
	}
	var ids []string
	for i := range x.list {
		if _, shell := interpreter(path.Base(x.list[i].Executable.Path)); shell && x.list[i].Rule == rule {
			ids = append(ids, x.list[i].ID)
		}
	}
	return ids
}

// match returns the first exception that covers what a rule found about a
// process, and counts it. line is the process and then the processes it
// descends from, as the process table knows them.
func (x *Exceptions) match(rule Rule, p *domain.Process, line []proctable.Entry) (*Exception, bool) {
	if x == nil || p.KernelThread || !trusted(p.ExeOwner, p.ExeMode) {
		return nil, false
	}
	// A program in a container is one file on the overlay of that container
	// and another in the layer below, which every container of the image has.
	// An exception can name either.
	candidates := x.byExe[p.Exe]
	if !p.ExeLayer.IsZero() {
		candidates = slices.Concat(candidates, x.byExe[p.ExeLayer])
	}
	for _, i := range candidates {
		ex := &x.list[i]
		if ex.Rule != rule {
			continue
		}
		if ex.DescendsFrom != nil && !descends(line, ex.DescendsFrom.File) {
			continue
		}
		if ex.Cgroup != "" && (len(line) == 0 || !inCgroup(line[0].Cgroup, ex.Cgroup)) {
			continue
		}
		x.hits[i]++
		return ex, true
	}
	return nil, false
}

// trusted reports whether a file can be changed only by root: it belongs to
// root and neither its group nor everyone else may write to it.
//
// It is asked again every time, about the file the kernel says is running, and
// not only when the exceptions are loaded. On some filesystems two files can
// share a device and an inode number, and this is what keeps a file made by
// someone else from passing for the one that was meant.
func trusted(owner, mode uint32) bool {
	const groupOrOtherWrite = 0o022
	return owner == 0 && mode&groupOrOtherWrite == 0
}

// descends reports whether one of the processes a process descends from runs
// the given file. line[0] is the process itself and does not count.
func descends(line []proctable.Entry, file domain.FileID) bool {
	for i := 1; i < len(line); i++ {
		a := &line[i]
		if (a.Exe == file || a.ExeLayer == file) && !a.KernelThread && trusted(a.ExeOwner, a.ExeMode) {
			return true
		}
	}
	return false
}

// inCgroup reports whether the path of a control group matches a pattern. An
// unknown path matches nothing.
func inCgroup(path, pattern string) bool {
	if path == "" {
		return false
	}
	if prefix, ok := strings.CutSuffix(pattern, below); ok {
		return strings.HasPrefix(path, prefix+"/")
	}
	return path == pattern
}

// OnlyRootWrites reports whether a file can be changed only by root, which an
// exception asks of every program it names.
func OnlyRootWrites(owner, mode uint32) bool {
	return trusted(owner, mode)
}
