/*
 * @file notify_linux_test.go
 * @brief Tests of what the service manager is told, over sockets of the test.
 * @author Santiago Caicedo
 */

package systemd

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// listen returns a datagram socket of that name.
func listen(t *testing.T, name string) *net.UnixConn {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestReadySendsTheMessageToTheSocketThatIsNamed(t *testing.T) {
	for kind, name := range map[string]string{
		"a socket with a file": filepath.Join(t.TempDir(), "notify"),
		"an abstract name":     fmt.Sprintf("@shellwatch-test-%d-%d", os.Getpid(), time.Now().UnixNano()),
	} {
		t.Run(kind, func(t *testing.T) {
			conn := listen(t, name)
			t.Setenv(socketEnv, name)
			if err := Ready(); err != nil {
				t.Fatalf("Ready: %v", err)
			}
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) != "READY=1" {
				t.Errorf("received %q, %v, want READY=1", buf[:n], err)
			}
		})
	}
}

func TestReadyDoesNothingWhenNobodyAsked(t *testing.T) {
	t.Setenv(socketEnv, "")
	if err := Ready(); err != nil {
		t.Errorf("Ready: %v", err)
	}
}

func TestReadyFailsWhenNobodyListens(t *testing.T) {
	for kind, name := range map[string]string{
		"a path that is not there": filepath.Join(t.TempDir(), "missing"),
		"an abstract name":         fmt.Sprintf("@shellwatch-test-nobody-%d", os.Getpid()),
	} {
		t.Run(kind, func(t *testing.T) {
			t.Setenv(socketEnv, name)
			if err := Ready(); err == nil {
				t.Error("Ready succeeded")
			}
		})
	}
}
