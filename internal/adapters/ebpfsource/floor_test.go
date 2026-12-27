//go:build linux && (amd64 || arm64)

/*
 * @file floor_test.go
 * @brief Tests of the oldest kernel that can attach the programs: how a release is compared with it and what a
 *        refusal of the kernel is turned into, with made-up releases, and on a real kernel that both agree
 *        with what it does.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// arm64Floor is the floor of arm64, so that it is tested on every machine.
var arm64Floor = floor{major: 6, minor: 4, needs: "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS"}

func TestAReleaseIsComparedWithTheFloor(t *testing.T) {
	tests := []struct {
		release string
		old     bool
	}{
		{"5.15.0-91-generic", true},
		{"6.1.0-28-arm64", true},
		{"6.3.13", true},
		{"6.4.0", false},
		{"6.4", false},
		{"6.6.87+", false},
		{"6.12.0-rc3", false},
		{"7.0.0-1024-azure", false},
		{"10.0", false},
		// What is not two numbers is left to the kernel.
		{"linux", false},
		{"6", false},
		{"", false},
		{"99999999999999999999.1", false},
		{"-1.2", false},
	}
	for _, tt := range tests {
		t.Run(tt.release, func(t *testing.T) {
			err := arm64Floor.check(tt.release)
			if (err != nil) != tt.old {
				t.Fatalf("check(%q) = %v, want an error: %t", tt.release, err, tt.old)
			}
			if err == nil {
				return
			}
			if !errors.Is(err, ErrCannotAttach) || !strings.Contains(err.Error(), "older than 6.4") {
				t.Errorf("check(%q) = %v, want %v and the floor", tt.release, err, ErrCannotAttach)
			}
		})
	}
}

func TestAReleaseFromTheMachineIsQuoted(t *testing.T) {
	err := arm64Floor.check("5.4\x1b[2J")
	if err == nil || strings.ContainsRune(err.Error(), '\x1b') {
		t.Errorf("check = %q, want the release escaped", err)
	}
}

func TestARefusalToAttachIsExplainedOnlyWhereThereIsAFloor(t *testing.T) {
	refused := fmt.Errorf("create raw tracepoint: %w", ebpf.ErrNotSupported)
	other := fmt.Errorf("create tracing link: %w", unix.EBUSY)

	got := arm64Floor.explain(refused)
	if !errors.Is(got, ErrCannotAttach) || !errors.Is(got, ebpf.ErrNotSupported) {
		t.Errorf("explain(%v) = %v, want it to match %v and keep what the kernel said", refused, got, ErrCannotAttach)
	}
	for _, want := range []string{"6.4", "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS"} {
		if !strings.Contains(got.Error(), want) {
			t.Errorf("explain(%v) = %q, want it to name %s", refused, got, want)
		}
	}
	if got := arm64Floor.explain(other); got != other { //nolint:errorlint // the same error, untouched
		t.Errorf("explain(%v) = %v, want it as it came", other, got)
	}
	if got := (floor{}).explain(refused); got != refused { //nolint:errorlint // the same error, untouched
		t.Errorf("without a floor explain(%v) = %v, want it as it came", refused, got)
	}
	if err := (floor{}).check("2.6.32"); err != nil {
		t.Errorf("without a floor check = %v, want nil", err)
	}
}

// TestTheKernelAgreesWithTheFloor asks a real kernel. Below the floor nothing
// may be loaded and the reason must be the release, and the kernel must refuse
// the attachment by itself too: that is what the floor stands for. From the
// floor on, the attachment must work.
func TestTheKernelAgreesWithTheFloor(t *testing.T) {
	requireRoot(t)
	release, err := kernelRelease()
	if err != nil {
		t.Fatal(err)
	}
	if attachFloor == (floor{}) {
		if err := probeAttach(); err != nil {
			t.Errorf("probeAttach = %v on an architecture without a floor, want nil", err)
		}
		return
	}
	if attachFloor.check(release) == nil {
		if err := probeAttach(); err != nil {
			t.Errorf("Linux %s is not older than the floor and probeAttach = %v", release, err)
		}
		return
	}

	for name, try := range map[string]func() error{
		"Open":       func() error { _, err := Open(Options{}); return err },
		"Check":      Check,
		"CheckBlock": func() error { return check(true) },
	} {
		err := try()
		if !errors.Is(err, ErrCannotAttach) || !strings.Contains(err.Error(), "older than") {
			t.Errorf("%s on Linux %s = %v, want %v and the floor", name, release, err, ErrCannotAttach)
		}
		if err != nil && strings.Contains(err.Error(), "verifier") {
			t.Errorf("%s on Linux %s shows what the verifier said: %v", name, release, err)
		}
	}
	err = probeAttach()
	if !errors.Is(err, ErrCannotAttach) || !strings.Contains(err.Error(), attachFloor.needs) {
		t.Errorf("probeAttach on Linux %s = %v, want %v naming %s: the kernel itself must refuse below the floor",
			release, err, ErrCannotAttach, attachFloor.needs)
	}
}
