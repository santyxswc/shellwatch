/*
 * @file baseline.go
 * @brief Writes the file of exceptions that a baseline proposes, for a person to finish.
 * @author Santiago Caicedo
 */

package config

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/baseline"
)

const baselineHeader = `# Exceptions proposed by shellwatch baseline.
#
# THIS IS NOT FINISHED. What was recorded can hold an attack, and an exception
# for it would hide the attacker. For each one below: find out what the program
# does, and then either write the reason or delete the entry. The sensor does
# not load a file with an exception that has no reason.
`

// WriteBaseline writes what a baseline found as a file of exceptions. The
// reasons are empty on purpose: such a file is refused by LoadExceptions, so
// nothing in it is in force until somebody has looked at it.
//
// resolve tells which file a path leads to on this machine; nil means Resolve.
func WriteBaseline(w io.Writer, c *baseline.Collector, resolve func(string) (Identity, error)) error {
	if resolve == nil {
		resolve = Resolve
	}
	out := bufio.NewWriter(w)
	fmt.Fprint(out, baselineHeader)

	var proposed, refused []*baseline.Finding
	for _, f := range c.Findings() {
		if f.Refused == "" {
			proposed = append(proposed, f)
		} else {
			refused = append(refused, f)
		}
	}
	if len(refused) > 0 {
		fmt.Fprintf(out, "#\n# LOOK AT THESE FIRST. No exception is proposed for them:\n")
		for _, f := range refused {
			fmt.Fprintf(out, "#\n# %s %s %s: %s\n", f.Rule, f.Rule.Info().Name, strconv.QuoteToASCII(f.Executable), f.Refused)
			writeEvidence(out, "# ", f)
		}
	}
	if c.LeftOut > 0 {
		fmt.Fprintf(out, "#\n# There was more: %d signal(s) are not here, because there were too many different ones.\n", c.LeftOut)
	}

	fmt.Fprintf(out, "version: %d\n\n", ExceptionsVersion)
	if len(proposed) == 0 {
		fmt.Fprintln(out, "exceptions: []")
		return out.Flush()
	}
	fmt.Fprintln(out, "exceptions:")
	used := make(map[string]bool)
	for i, f := range proposed {
		if i > 0 {
			fmt.Fprintln(out)
		}
		writeEvidence(out, "  # ", f)
		if id, err := resolve(f.Executable); err != nil || id.File != f.File {
			fmt.Fprintln(out, "  # On this machine that path is not the file that was recorded.")
		}
		fmt.Fprintf(out, "  - id: %s\n    rule: %s\n    reason: \"\"\n    executable: %s\n", uniqueID(f, used), f.Rule, strconv.Quote(f.Executable))
		if f.DescendsFrom != "" {
			fmt.Fprintf(out, "    descends_from: %s\n", strconv.Quote(f.DescendsFrom))
		}
		if f.Cgroup != "" {
			fmt.Fprintf(out, "    cgroup: %s\n", strconv.Quote(f.Cgroup))
		}
	}
	return out.Flush()
}

// writeEvidence writes what was seen, as comments. The names were chosen by the
// watched system, and are quoted so that none of them can end the comment.
func writeEvidence(w io.Writer, indent string, f *baseline.Finding) {
	fmt.Fprintf(w, "%sseen %d time(s), from %s to %s\n", indent, f.Count, f.First.UTC().Format(time.RFC3339), f.Last.UTC().Format(time.RFC3339))
	if len(f.Args) > 0 {
		fmt.Fprintf(w, "%sarguments: %s\n", indent, quoteList(f.Args))
	}
	if len(f.Lineage) > 0 {
		fmt.Fprintf(w, "%sdescends:  %s\n", indent, quoteList(f.Lineage))
	}
	if len(f.Peers) > 0 {
		fmt.Fprintf(w, "%sconnected: %s\n", indent, strings.Join(f.Peers, ", "))
	}
}

// quoteList writes strings in printable ASCII on one line.
func quoteList(list []string) string {
	quoted := make([]string, len(list))
	for i, s := range list {
		quoted[i] = strconv.QuoteToASCII(s)
	}
	return strings.Join(quoted, " ")
}

// uniqueID makes an id for an exception from the name of the program.
func uniqueID(f *baseline.Finding, used map[string]bool) string {
	base := strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, path.Base(f.Executable))
	base = strings.Trim(base, "-_")
	if base == "" {
		base = "program"
	}
	base = base[:min(len(base), 50)] + "-" + strings.ToLower(string(f.Rule))
	id := base
	for n := 2; used[id]; n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	used[id] = true
	return id
}
