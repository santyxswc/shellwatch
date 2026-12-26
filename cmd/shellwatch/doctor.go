/*
 * @file doctor.go
 * @brief The doctor command: says whether the sensor can run on this machine, and why not.
 * @author Santiago Caicedo
 */

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/santyxswc/shellwatch/internal/adapters/ebpfsource"
	"github.com/santyxswc/shellwatch/internal/adapters/hostinfo"
	"github.com/santyxswc/shellwatch/internal/app"
)

const formatJSON = "json"

// liveDoctorFacts collects the facts of the running machine, and tries to load
// the sensor's programs into its kernel without attaching them.
func liveDoctorFacts() (app.HostFacts, error) {
	c := hostinfo.Live()
	c.LoadPrograms = ebpfsource.Check
	c.CheckBlock = ebpfsource.CheckBlock
	return c.Collect()
}

// cmdDoctor reports whether the sensor can run on the machine that collect
// describes. It returns exitOK when it can and exitError when it cannot.
func cmdDoctor(args []string, stdout, stderr io.Writer, collect func() (app.HostFacts, error)) int {
	fs := newFlagSet("doctor", stderr)
	format := fs.String("output", formatText, "output format: text or json")
	if ok, code := parseFlags(fs, args, 0, stderr); !ok {
		return code
	}
	var write func(io.Writer, app.Report) error
	switch *format {
	case formatText:
		write = writeReportText
	case formatJSON:
		write = writeReportJSON
	default:
		fmt.Fprintf(stderr, "shellwatch doctor: unknown output format %q (want %s or %s)\n", *format, formatText, formatJSON)
		return exitUsage
	}

	facts, err := collect()
	if err != nil {
		fmt.Fprintf(stderr, "shellwatch doctor: %v\n", err)
		return exitError
	}
	report := app.Diagnose(facts)
	if err := write(stdout, report); err != nil {
		fmt.Fprintf(stderr, "shellwatch doctor: write the report: %v\n", err)
		return exitError
	}
	if !report.CanRun {
		return exitError
	}
	return exitOK
}

// writeReportJSON writes the report as one JSON object.
func writeReportJSON(w io.Writer, report app.Report) error {
	return json.NewEncoder(w).Encode(report)
}

// writeReportText writes one aligned line per check and then the verdict.
func writeReportText(w io.Writer, report app.Report) error {
	labels := map[app.Status]string{
		app.StatusOK:      "[ok]",
		app.StatusWarn:    "[warn]",
		app.StatusFail:    "[FAIL]",
		app.StatusUnknown: "[ ? ]",
	}
	width := 0
	for _, c := range report.Checks {
		width = max(width, len(c.Title))
	}

	out := bufio.NewWriter(w)
	count := make(map[app.Status]int)
	for _, c := range report.Checks {
		count[c.Status]++
		fmt.Fprintf(out, "%-6s %-*s  %s\n", labels[c.Status], width, c.Title, c.Detail)
	}
	verdict := "The sensor can run here"
	if !report.CanRun {
		verdict = fmt.Sprintf("The sensor cannot run here: %d check(s) failed", count[app.StatusFail])
	}
	if n := count[app.StatusUnknown]; n > 0 {
		verdict += fmt.Sprintf("; %d could not be checked", n)
	}
	fmt.Fprintf(out, "\n%s.\n", verdict)
	return out.Flush()
}
