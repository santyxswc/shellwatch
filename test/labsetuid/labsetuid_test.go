//go:build linux && (amd64 || arm64)

/*
 * @file labsetuid_test.go
 * @brief Tests that the programs of the lab that give root away are never installed outside a throwaway virtual machine.
 * @author Santiago Caicedo
 */

package labsetuid

import (
	"errors"
	"os"
	"testing"

	"github.com/santyxswc/shellwatch/test/labmodule"
)

func TestTheProgramIsRefusedOutsideAThrowawayMachine(t *testing.T) {
	if labmodule.Throwaway() == nil {
		t.Skip("this is a throwaway machine")
	}
	dir := t.TempDir()
	p, err := Install(dir, os.Getuid())
	if p != nil || !errors.Is(err, labmodule.ErrNotAThrowawayVM) {
		t.Fatalf("Install = %v, %v; want %v", p, err, labmodule.ErrNotAThrowawayVM)
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("Install left %v behind (%v), want nothing: it must refuse before it builds", left, err)
	}
}
