/*
 * @file doctor_test.go
 * @brief Tests of the doctor command: exit codes and both output formats.
 * @author Santiago Caicedo
 */

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app"
)

// doctorHost returns the facts of a machine the sensor can run on, with one
// warning and one check that could not be made.
func doctorHost() app.HostFacts {
	hooks := make(map[string]app.Presence)
	for _, h := range app.Hooks() {
		hooks[h.Name] = app.Present
	}
	disabled := 0
	return app.HostFacts{
		Machine:                 "x86_64",
		KernelRelease:           "6.12.1",
		BTF:                     app.Present,
		CapEff:                  1 << 21,
		CapEffKnown:             true,
		Lockdown:                app.LockdownNone,
		UnprivilegedBPFDisabled: &disabled,
		LSMs:                    []string{"yama"},
		CgroupV2:                app.Present,
		Hooks:                   hooks,
		RingBuf:                 app.ProbeSupported,
		Tracing:                 app.ProbeNeedsPrivileges,
		Programs:                app.ProbeSupported,
	}
}

// doctor runs the command over facts.
func doctor(facts app.HostFacts, err error, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = cmdDoctor(args, &out, &errOut, func() (app.HostFacts, error) { return facts, err })
	return code, out.String(), errOut.String()
}

func TestDoctorText(t *testing.T) {
	code, stdout, stderr := doctor(doctorHost(), nil)
	if code != exitOK || stderr != "" {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr)
	}
	for _, want := range []string{"[ok]   Architecture", "[warn] Security modules", "[ ? ]  Tracing programs", "The sensor can run here; 1 could not be checked.\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to contain %q", stdout, want)
		}
	}

	facts := doctorHost()
	facts.BTF = app.Absent
	facts.KernelRelease = "\x1b[2J"
	code, stdout, _ = doctor(facts, nil)
	if code != exitError || !strings.Contains(stdout, "[FAIL] Kernel BTF") ||
		!strings.Contains(stdout, "The sensor cannot run here: 1 check(s) failed") {
		t.Errorf("exit code = %d, stdout = %q", code, stdout)
	}
	if strings.Contains(stdout, "\x1b") {
		t.Errorf("stdout holds a raw escape: %q", stdout)
	}
}

func TestDoctorJSON(t *testing.T) {
	code, stdout, stderr := doctor(doctorHost(), nil, "-output", "json")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr)
	}
	var got struct {
		Checks []map[string]string `json:"checks"`
		CanRun bool                `json:"can_run"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout = %q: %v", stdout, err)
	}
	if !got.CanRun || len(got.Checks) == 0 {
		t.Fatalf("report = %+v", got)
	}
	want := map[string]string{"id": "arch", "title": "Architecture", "status": "ok", "detail": "x86-64"}
	for key, value := range want {
		if got.Checks[0][key] != value {
			t.Errorf("%s = %q, want %q", key, got.Checks[0][key], value)
		}
	}
}

// brokenWriter fails every write.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestDoctorProblems(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		err    error
		code   int
		stderr string
	}{
		{name: "bad output", args: []string{"-output", "xml"}, code: exitUsage, stderr: `unknown output format "xml"`},
		{name: "argument", args: []string{"now"}, code: exitUsage, stderr: "expected 0 argument(s)"},
		{name: "unknown flag", args: []string{"-x"}, code: exitUsage, stderr: "not defined"},
		{name: "help", args: []string{"-h"}, code: exitOK, stderr: "-output"},
		{name: "collect fails", err: errors.New("no uname"), code: exitError, stderr: "no uname"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := doctor(doctorHost(), tt.err, tt.args...)
			if code != tt.code || stdout != "" || !strings.Contains(stderr, tt.stderr) {
				t.Errorf("exit code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
			}
		})
	}

	var errOut bytes.Buffer
	code := cmdDoctor(nil, brokenWriter{}, &errOut, func() (app.HostFacts, error) { return doctorHost(), nil })
	if code != exitError || !strings.Contains(errOut.String(), "disk full") {
		t.Errorf("exit code = %d, stderr = %q", code, errOut.String())
	}
}

func TestDoctorIsACommand(t *testing.T) {
	d := deps{hostFacts: func() (app.HostFacts, error) { return doctorHost(), nil }}

	code, stdout, stderr := invoke(d, "doctor", "-output", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr)
	}
	if !strings.Contains(stdout, `"id":"programs","title":"Sensor programs","status":"ok"`) {
		t.Errorf("stdout = %q, want the check of the sensor's own programs", stdout)
	}
}
