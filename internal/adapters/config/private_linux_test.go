//go:build linux

/*
 * @file private_linux_test.go
 * @brief Tests, on real files, of who may write the file of exceptions and of the identity of a file.
 * @author Santiago Caicedo
 */

package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// emptyDocument is the smallest valid file of exceptions.
const emptyDocument = "version: 1\n"

// currentUser returns the id of the user running the tests.
func currentUser() uint32 {
	return uint32(os.Geteuid())
}

// fileWithMode writes a file and gives it a mode, whatever the umask is.
func fileWithMode(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := writeConfig(t, content)
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadExceptionsAcceptsAFileOnlyItsOwnerCanWrite(t *testing.T) {
	padding := "#" + strings.Repeat("a", maxFileBytes-len(emptyDocument)-2) + "\n"
	tests := []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{name: "private", content: emptyDocument, mode: 0o600},
		{name: "readable by all", content: emptyDocument, mode: 0o644},
		{name: "read only", content: emptyDocument, mode: 0o400},
		{name: "as large as the limit", content: emptyDocument + padding, mode: 0o600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := fileWithMode(t, tt.content, tt.mode)
			got, err := LoadExceptions(path, Options{Owners: []uint32{currentUser()}})
			if err != nil || got.Set.Len() != 0 {
				t.Errorf("LoadExceptions = %+v, %v, want an empty set", got, err)
			}
		})
	}
	// With no options the user the sensor runs as is accepted.
	if _, err := LoadExceptions(fileWithMode(t, emptyDocument, 0o600), Options{}); err != nil {
		t.Errorf("LoadExceptions with no options: %v", err)
	}
}

func TestLoadExceptionsRefusesAFileOthersCouldHaveWritten(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(fileWithMode(t, emptyDocument, 0o600), link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo.yaml")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	me := []uint32{currentUser()}

	tests := []struct {
		name   string
		path   string
		owners []uint32
		want   string
		is     error
	}{
		{name: "writable by its group", path: fileWithMode(t, emptyDocument, 0o620), owners: me, want: "(mode 0620)"},
		{name: "writable by everyone", path: fileWithMode(t, emptyDocument, 0o602), owners: me, want: "(mode 0602)"},
		{
			name: "of another user", path: fileWithMode(t, emptyDocument, 0o600),
			owners: []uint32{currentUser() + 1}, want: "it must belong to root or to the user the sensor runs as",
		},
		{name: "no owner accepted", path: fileWithMode(t, emptyDocument, 0o600), owners: []uint32{}, want: "belongs to uid"},
		{name: "a symbolic link", path: link, owners: me, want: "is a symbolic link"},
		{name: "a directory", path: dir, owners: me, want: "is not a regular file"},
		{name: "a FIFO", path: fifo, owners: me, want: "is not a regular file"},
		{
			name: "larger than the limit", path: fileWithMode(t, strings.Repeat("#", maxFileBytes+1), 0o600),
			owners: me, want: "the limit is 1048576",
		},
		{name: "missing", path: filepath.Join(dir, "missing.yaml"), owners: me, want: "missing.yaml", is: fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := LoadExceptions(tt.path, Options{Owners: tt.owners})
			if err == nil || got != nil {
				t.Fatalf("LoadExceptions = %+v, %v, want an error", got, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to say %q", err, tt.want)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want it to wrap %v", err, tt.is)
			}
		})
	}
}

func TestResolveGivesTheIdentityOfTheFile(t *testing.T) {
	path := fileWithMode(t, "#!/bin/sh\n", 0o700)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat gave %T", info.Sys())
	}

	got, err := Resolve(path)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.File.Ino != st.Ino || got.File.IsZero() {
		t.Errorf("file = %+v, want inode %d", got.File, st.Ino)
	}
	if got.Owner != st.Uid || got.Mode != modeRegular|0o700 {
		t.Errorf("owner %d and mode %o, want %d and %o", got.Owner, got.Mode, st.Uid, modeRegular|0o700)
	}

	through, err := Resolve(link)
	if err != nil || through != got {
		t.Errorf("Resolve of a link = %+v, %v, want %+v", through, err, got)
	}
}

func TestResolveOfAPathThatDoesNotExist(t *testing.T) {
	_, err := Resolve(filepath.Join(t.TempDir(), "missing"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want it to wrap %v", err, fs.ErrNotExist)
	}
}
