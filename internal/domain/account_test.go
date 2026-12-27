/*
 * @file account_test.go
 * @brief Tests of what a file of /etc is to the accounts: the list of the files, the names that sudo does not read
 *        and the locks.
 * @author Santiago Caicedo
 */

package domain

import "testing"

func TestRoleOfAFile(t *testing.T) {
	tests := []struct {
		dir   AccountDir
		name  string
		links uint32
		cut   bool
		want  AccountRole
	}{
		{DirEtc, "passwd", 1, false, Accounts},
		{DirEtc, "shadow", 1, false, Accounts},
		{DirEtc, "group", 1, false, Accounts},
		{DirEtc, "gshadow", 1, false, Accounts},
		{DirEtc, "sudoers", 1, false, Elevation},
		{DirEtc, "sudoers.d", 1, false, Elevation},
		{DirEtc, "doas.conf", 1, false, Elevation},
		{DirEtc, ".pwd.lock", 1, false, AccountLock},
		{DirEtc, "passwd.lock", 1, false, AccountLock},
		{DirEtc, "gshadow.lock", 2, false, AccountLock},
		{DirEtc, "sudoers.lock", 1, false, NotAccount},
		{DirEtc, "passwd-", 1, false, NotAccount},
		{DirEtc, "passwd+", 1, false, NotAccount},
		{DirEtc, "Passwd", 1, false, NotAccount},
		{DirEtc, "hostname", 1, false, NotAccount},
		{DirEtc, "", 1, false, NotAccount},
		{DirSudoers, "admins", 1, false, Elevation},
		{DirSudoers, "passwd", 1, false, Elevation},
		{DirSudoers, "10-admins", 1, false, Elevation},
		{DirSudoers, "admins.tmp", 1, false, NotAccount},
		{DirSudoers, "admins~", 1, false, NotAccount},
		{DirSudoers, ".admins", 1, false, NotAccount},
		{DirSudoers, "admins.tmp", 2, false, Elevation},
		{DirSudoers, "admins.tmp", 1, true, Elevation},
		{AccountDir(9), "passwd", 1, false, NotAccount},
		{0, "passwd", 1, false, NotAccount},
	}
	for _, tt := range tests {
		c := AccountChange{Dir: tt.dir, Name: tt.name, Links: tt.links, NameTruncated: tt.cut}
		if got := c.Role(); got != tt.want {
			t.Errorf("%s/%s with %d name(s): role %d, want %d", tt.dir.Path(), tt.name, tt.links, got, tt.want)
		}
	}
}

func TestRoleOfTheOtherName(t *testing.T) {
	c := AccountChange{Dir: DirEtc, Name: "shadow.bak", How: AccountLinked, Other: "shadow", OtherHere: true}
	if got := c.OtherRole(); got != Accounts {
		t.Errorf("role %d for a name next to the file, want that of the file", got)
	}
	c.OtherHere = false
	if got := c.OtherRole(); got != NotAccount {
		t.Errorf("role %d for a name in another directory, want none", got)
	}
	// Where a symbolic link leads is a path, and not a name of the directory.
	c = AccountChange{Dir: DirEtc, Name: "x", How: AccountSymlinked, Other: "passwd", OtherHere: true}
	if got := c.OtherRole(); got != NotAccount {
		t.Errorf("role %d for where a symbolic link leads, want none", got)
	}
}

func TestWordsOfAChange(t *testing.T) {
	for how := AccountOpened; how <= AccountLinkedOut; how++ {
		word := how.String()
		if back, ok := ParseAccountHow(word); word == "" || !ok || back != how {
			t.Errorf("way %d is %q, which reads back as %d (%v)", how, word, back, ok)
		}
	}
	if _, ok := ParseAccountHow("erased"); ok {
		t.Error("a word that is no way was read as one")
	}
	if AccountHow(0).String() != "" || AccountHow(99).String() != "" {
		t.Error("a way that is not known has a word")
	}
	c := AccountChange{Dir: DirSudoers, Name: "lab"}
	if got := c.Path(); got != "/etc/sudoers.d/lab" {
		t.Errorf("Path() = %q", got)
	}
	if got := AccountDir(0).Path(); got != "" {
		t.Errorf("a directory that is not known has the path %q", got)
	}
}
