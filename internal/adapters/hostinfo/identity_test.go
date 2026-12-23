/*
 * @file identity_test.go
 * @brief Tests of what tells this machine and its boot from any other.
 * @author Santiago Caicedo
 */

package hostinfo

import (
	"os"
	"regexp"
	"runtime"
	"testing"
)

func TestIdentityGivesTheNameOfTheMachineAndTheIDOfItsBoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux says which boot this is")
	}
	hostname, bootID := Identity()
	want, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if hostname != want {
		t.Errorf("hostname = %q, want %q", hostname, want)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`).MatchString(bootID) {
		t.Errorf("boot id = %q, want a UUID", bootID)
	}
	if _, again := Identity(); again != bootID {
		t.Errorf("the boot id changed from %q to %q", bootID, again)
	}
}
