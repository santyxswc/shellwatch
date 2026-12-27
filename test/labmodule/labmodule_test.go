//go:build linux && (amd64 || arm64)

/*
 * @file labmodule_test.go
 * @brief The module of the lab must refuse every machine but the throwaway ones, and there it must do what it says.
 * @author Santiago Caicedo
 */

package labmodule

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// kernelTestsEnv is set by the targets that run tests in a virtual machine.
const kernelTestsEnv = "SHELLWATCH_KERNEL_TESTS"

func TestTheModuleIsRefusedOutsideAThrowawayMachine(t *testing.T) {
	if Throwaway() == nil {
		t.Skip("this is a throwaway machine")
	}
	dir := t.TempDir()
	m, err := Load(dir)
	if m != nil || !errors.Is(err, ErrNotAThrowawayVM) {
		t.Fatalf("Load = %v, %v; want %v", m, err, ErrNotAThrowawayVM)
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("Load left %v behind (%v), want nothing: it must refuse before it builds", left, err)
	}
}

func TestTheModuleIsBuiltOnlyForOneArchitecture(t *testing.T) {
	err := Buildable()
	if runtime.GOARCH == "amd64" {
		if err != nil {
			t.Fatalf("Buildable = %v on x86-64, want nil", err)
		}
		return
	}
	if !errors.Is(err, ErrNotBuiltHere) || !strings.Contains(err.Error(), runtime.GOARCH) {
		t.Fatalf("Buildable = %v, want %v and the name of this architecture", err, ErrNotBuiltHere)
	}
	// What follows is seen only where the other refusal does not come first.
	if err := Throwaway(); err != nil {
		return
	}
	dir := t.TempDir()
	m, err := Load(dir)
	if m != nil || !errors.Is(err, ErrNotBuiltHere) {
		t.Fatalf("Load = %v, %v; want %v", m, err, ErrNotBuiltHere)
	}
	if object, err := Build(dir, Variant{}); object != "" || !errors.Is(err, ErrNotBuiltHere) {
		t.Fatalf("Build = %q, %v; want %v", object, err, ErrNotBuiltHere)
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("%v was left behind (%v), want nothing: it must refuse before it builds", left, err)
	}
	if _, err := os.Stat(Trigger); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the module is in the kernel (%v), want it not to be", err)
	}
}

func TestEachActGivesWhatItSays(t *testing.T) {
	if err := Throwaway(); err != nil {
		if os.Getenv(kernelTestsEnv) != "" && os.Geteuid() == 0 {
			t.Skipf("only in a virtual machine of the tests: %v", err)
		}
		t.Skip("needs a virtual machine; run `make test-vm`")
	}
	if err := Buildable(); err != nil {
		t.Skip(err)
	}
	m, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Unload(); err != nil {
			t.Error(err)
		}
	})

	const user = 12345
	// What the shell sees of itself afterwards, read without starting a
	// program: the four user ids and the effective capabilities.
	const show = `while read -r key a b c d; do case $key in Uid:) echo "$a $b $c $d";; CapEff:) echo "$a";; esac; done < /proc/$$/status`
	none := strings.Repeat("0", 16)
	for _, tt := range []struct {
		act, ids string
		capable  bool
	}{
		{act: "", ids: "12345 12345 12345 12345"},
		{act: ActRoot, ids: "0 0 0 0", capable: true},
		{act: ActEffective, ids: "12345 0 12345 0"},
		{act: ActCapabilities, ids: "12345 12345 12345 12345", capable: true},
		{act: ActOverwrite + " $$", ids: "0 0 0 0"},
		{act: ActReplace + " $$", ids: "0 0 0 0", capable: true},
		// The system says it is still an ordinary user. That it acts as root
		// is checked by the escalation that uses it.
		{act: ActActAs + " $$", ids: "12345 12345 12345 12345"},
	} {
		t.Run("act "+tt.act, func(t *testing.T) {
			script := show
			if tt.act != "" {
				script = fmt.Sprintf("echo %s > %s || exit 1; %s", tt.act, Trigger, show)
			}
			cmd := exec.Command("sh", "-c", script)
			cmd.Dir = "/"
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: user, Gid: user}}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			ids, caps, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
			if ids != tt.ids || (caps != none) != tt.capable {
				t.Errorf("ids %q and capabilities %q, want %q and capable = %v", ids, caps, tt.ids, tt.capable)
			}
		})
	}
	if err := os.WriteFile(Trigger, []byte("nonsense"), 0); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("an act it does not know gives %v, want %v", err, syscall.EINVAL)
	}
}
