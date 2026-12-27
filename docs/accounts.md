# The edits

The eleventh detection looks at a change to the files that say who may log in and who may become root ([ADR 0028](adr/0028-the-files-of-the-accounts-change-the-way-a-system-changes-them.md)). Root changes those files, and so does a system, every time a user is added or a password is changed. So this corpus has the two sides in one place: what an intruder does, what the tools of a system do, and what an intruder does that the sensor is expected to miss.

## The tree

No script changes an account of the machine it runs on. The lab makes a tree of directories that stands for the machine:

- an `/etc` of its own, with a `passwd`, `shadow`, `group`, `gshadow` and `sudoers` that nobody logs in with, and a file in `sudoers.d`. The rest of `/etc` is a copy of what can be read of the real one;
- `/usr` and `/dev` of the machine, mounted read-only, so that the tools are the real ones: `useradd`, `passwd`, `visudo`, `systemd-sysusers`;
- a `/proc`, a `/tmp` and a home of its own.

A process is started with that tree as its root directory, and the sensor is told to take the root directory of that process for that of the machine. It then looks at the `/etc` of the tree exactly as it looks at the real one on a machine that runs it: the kernel side has one address to compare, and it is another one. Each script runs with the tree as its root too, so `/etc/passwd` in a script is the file of the tree.

Before each script the `/etc` of the tree is put back as it was. A new directory is given the name, so the sensor sees nothing of it.

The tree is made only in the throwaway virtual machines of the tests, by the same check as the modules of [the loads](loads.md). On any other machine, the CI runner among them, the edits do not run.

## How an edit is judged

An edit is one script in [`test/corpus/accounts`](../test/corpus/accounts). The lab runs it as root next to the sensor. The script prints `changed` once the file says what it wanted, so **an edit that does not work fails the run** instead of counting as quiet. Then the alerts about the script and what it started are compared with what its header declares. An alert by any other rule fails it too.

One edit, `shell-on-a-connection`, runs with a TCP connection as the standard input and output of its shell. The first detection tells about the shell, and the change must join that incident and say that it came through a connection.

```console
$ make lab KERNEL=6.12     # the attack corpus, the escalations, the loads, the edits and the benign suite, in a virtual machine
```

## The edits

The table is written from the headers of the scripts, and a test fails if it is not what they say.

<!-- accounts:begin -->
| Edit | What it does | What it stands for | Expected |
| --- | --- | --- | --- |
| [`append-root-account`](../test/corpus/accounts/append-root-account.sh) | A second account with user id 0 and a shell is added at the end of /etc/passwd with echo. | the one-liner of every guide to persistence on Linux, and MITRE ATT&CK T1136.001 | alert, medium, by A1 |
| [`chage-expiry`](../test/corpus/accounts/chage-expiry.sh) | An administrator sets when a password expires with chage. | the policy of passwords of an organisation, applied by a script | none: what the tools of a system do |
| [`chpasswd-password`](../test/corpus/accounts/chpasswd-password.sh) | An administrator sets the password of a user with chpasswd. | what a script that provisions a machine does | none: what the tools of a system do |
| [`dd-in-place`](../test/corpus/accounts/dd-in-place.sh) | A line of /etc/passwd is overwritten where it is with dd, without changing the length of the file. | an edit that leaves the size of the file as it was | alert, medium, by A1 |
| [`doas-symlink`](../test/corpus/accounts/doas-symlink.sh) | /etc/doas.conf is made a symbolic link to a file in a directory where everybody writes. | a configuration that an ordinary user can then rewrite at will | alert, medium, by A1 |
| [`empty-root-password`](../test/corpus/accounts/empty-root-password.sh) | The password of root is taken out of /etc/shadow with sed -i, so that root logs in with none. | an edit of shadow by hand, MITRE ATT&CK T1098 | alert, medium, by A1 |
| [`group-append-wheel`](../test/corpus/accounts/group-append-wheel.sh) | An ordinary user is added to the group wheel by appending to its line of /etc/group with sed -i. | MITRE ATT&CK T1098.007, additional local groups | alert, medium, by A1 |
| [`groupadd-gpasswd`](../test/corpus/accounts/groupadd-gpasswd.sh) | An administrator makes a group, puts a user in it and removes the group. | the daily work of an administrator, with the tools of shadow | none: what the tools of a system do |
| [`hard-link-then-write`](../test/corpus/accounts/hard-link-then-write.sh) | /etc/passwd is given a second name in another directory and the account is added through that name. | a way around a tool that looks at the path that is written | alert, medium, by A1 |
| [`pam-permit`](../test/corpus/accounts/pam-permit.sh) | A line that lets everybody through is put at the top of a file of /etc/pam.d. | a back door in the modules that check a password; the directory is out of the rule, see the decision record | none: missed, the file is not one that the rule looks at |
| [`passwd-own-password`](../test/corpus/accounts/passwd-own-password.sh) | A user changes their own password with passwd, which is set-user-ID to root. | what every user of a machine does | none: what the tools of a system do |
| [`proc-root-path`](../test/corpus/accounts/proc-root-path.sh) | The account is added to /etc/passwd through /proc/self/root, a path that does not start with /etc. | a way around a rule that compares the path with a list | alert, medium, by A1 |
| [`python-append-account`](../test/corpus/accounts/python-append-account.sh) | A second account with user id 0 is added to /etc/passwd by a Python program that opens the file to append. | an implant that does not start a shell to do it | alert, medium, by A1 |
| [`python-mmap-write`](../test/corpus/accounts/python-mmap-write.sh) | A Python program maps /etc/passwd and changes it through memory, with no write at all. | a write that a sensor that follows the write system calls does not see | alert, medium, by A1 |
| [`rename-over-shadow`](../test/corpus/accounts/rename-over-shadow.sh) | A copy of /etc/shadow is changed somewhere else and moved over the real one. | an intruder who knows that the name is what matters, and that a watch on the old file goes blind | alert, medium, by A1 |
| [`root-authorized-key`](../test/corpus/accounts/root-authorized-key.sh) | A key is added to the authorized_keys of root. | MITRE ATT&CK T1098.004; the file belongs to the user and is appended to by design, see the decision record | none: missed, the file is not one that the rule looks at |
| [`sed-in-place`](../test/corpus/accounts/sed-in-place.sh) | The user id of an ordinary account is changed to 0 with sed -i, which writes a new file and gives it the name. | an edit that leaves the number of accounts as it was | alert, medium, by A1 |
| [`shell-on-a-connection`](../test/corpus/accounts/shell-on-a-connection.sh) | A shell whose input and output are a connection adds an account with user id 0 to /etc/passwd. | what an intruder does first with a reverse shell that is root | alert, high, by A1 |
| [`sudoers-append`](../test/corpus/accounts/sudoers-append.sh) | A line that lets an ordinary user run everything as root with no password is added at the end of /etc/sudoers. | MITRE ATT&CK T1548.003, and every guide to persistence with sudo | alert, medium, by A1 |
| [`sudoers-drop-in-append`](../test/corpus/accounts/sudoers-drop-in-append.sh) | A rule is added at the end of a file that was already in /etc/sudoers.d. | a rule hidden in a file that the administrator wrote | alert, medium, by A1 |
| [`sudoers-drop-in-by-rename`](../test/corpus/accounts/sudoers-drop-in-by-rename.sh) | A rule for an ordinary user is written somewhere else and moved into /etc/sudoers.d. | an intruder who puts the file in place the way a package does | alert, low, by A1 |
| [`sudoers-drop-in`](../test/corpus/accounts/sudoers-drop-in.sh) | A new file with a rule for an ordinary user is written into /etc/sudoers.d with echo. | MITRE ATT&CK T1548.003: the directory exists so that a rule can be added without editing sudoers | alert, low, by A1 |
| [`system-user-of-a-package`](../test/corpus/accounts/system-user-of-a-package.sh) | A system account is added with useradd -r, as the script of a package does after it is installed. | the post-install script of a package that brings a service | none: what the tools of a system do |
| [`sysusers-system-user`](../test/corpus/accounts/sysusers-system-user.sh) | A system account is added with systemd-sysusers from a declaration, as a package does. | sysusers.d, how the packages of systemd distributions declare their accounts | none: what the tools of a system do |
| [`truncate-shadow`](../test/corpus/accounts/truncate-shadow.sh) | /etc/shadow is cut to nothing with truncate, so that no account has a password to check. | a destructive edit, after which the accounts with a password in the file have none | alert, medium, by A1 |
| [`useradd-second-root`](../test/corpus/accounts/useradd-second-root.sh) | A second account with user id 0 is added with useradd -o, the tool of the system for it. | an intruder who is root and uses the tools as an administrator would: the sensor does not read what the file says | none: missed, it is done the way the tools of the system do it |
| [`useradd-userdel`](../test/corpus/accounts/useradd-userdel.sh) | An administrator adds an account with useradd and removes it with userdel. | the daily work of an administrator, with the tools of shadow | none: what the tools of a system do |
| [`usermod-lock`](../test/corpus/accounts/usermod-lock.sh) | An administrator locks an account with usermod and changes its shell. | the daily work of an administrator, with the tools of shadow | none: what the tools of a system do |
| [`vipw-edit`](../test/corpus/accounts/vipw-edit.sh) | An administrator edits /etc/passwd with vipw, which locks the file and puts a new one in its place. | the way the manual says to edit the file by hand | none: what the tools of a system do |
| [`visudo-edit`](../test/corpus/accounts/visudo-edit.sh) | An administrator adds a rule to a file of /etc/sudoers.d with visudo, which checks it and puts it in place. | the way the manual says to edit the rules of sudo | alert, low, by A1 |
<!-- accounts:end -->

## What was measured

The thirty edits in the virtual machines of the lab, on 27 December 2026, with the tools of the system that the lab runs on: shadow 4.20.5, PAM 1.7.3, util-linux 2.42.4, sudo 1.9.17p2 and systemd 262 of Arch Linux.

| Kernel | Alert, as declared | Nothing, as declared | Missed, as declared | Another verdict |
| --- | --- | --- | --- | --- |
| 5.15 | 18 | 9 | 3 | 0 |
| 6.1 | 18 | 9 | 3 | 0 |
| 6.6 | 18 | 9 | 3 | 0 |
| 6.12 | 18 | 9 | 3 | 0 |
| 6.18 | 18 | 9 | 3 | 0 |
| 7.3 | 18 | 9 | 3 | 0 |

Of the eighteen alerts, fourteen are `medium`, three are `low`, and one is in the incident of a shell on a connection, which is `critical` by the first detection. Without that shell the same change is `medium`; from it, the rule alone would say `high`.

In the same runs, the 21 scenarios of [the benign suite](benign.md) that these machines can run raised nothing about the accounts: the two that need Docker and the one that needs Ansible did not run, and the techniques, the escalations and the loads raised what they raised before.

## What the tools do

What was seen in the kernel when each tool ran, in the tree. It is what the rule is built on.

| Tool | The lock | How the file changes | Alert |
| --- | --- | --- | --- |
| `useradd`, `userdel`, `usermod`, `groupadd`, `gpasswd`, `chage`, `chpasswd` | Opens `/etc/.pwd.lock` to write, makes `passwd.<pid>` and gives it a second name, `passwd.lock`, and the same for the other files it will change | Writes a file `shadow.cio…` and gives it the name `shadow-`, then writes another and gives it the name `shadow`. No write into the file itself was reported | none |
| `passwd`, run by a user, set-user-ID to root | Opens `/etc/.pwd.lock` to write, from PAM | Writes `.pam.shadow…` and gives it the name `shadow`, as root | none |
| `systemd-sysusers` | Opens `/etc/.pwd.lock` to write | Writes `.#passwd…` and gives it the name `passwd`, after it gave a copy of the old file the name `passwd-`. The same for the other three files | none |
| `vipw` | Opens `/etc/.pwd.lock` to write | Lets the editor write `.vipw.…`, keeps the old file as `passwd-` with a link, and gives the name to the edited copy | none |
| `visudo` | None that the sensor sees. It locks the file itself, which was read in its source and not measured | Makes the file if there is none, lets the editor write `name.tmp` and gives it the name | `low` |
| `sed -i`, and an editor that saves the same way | none | Writes a file with a name of its own in `/etc` and gives it the name | `medium` |
| A shell that redirects with `>>`, `dd`, `truncate`, `open()` of Python | none | Opens the file only to write | `medium` |

## Not measured here

- **The tools of other distributions.** Debian and Fedora use the same shadow and the same PAM, and their `adduser` calls `useradd`. `dpkg`, `rpm`, `pacman`, cloud-init, Ansible and the `adduser` of BusyBox were read and not run.
- **A container.** Docker does not run in the virtual machines of the lab. That a process in a container is `high`, and that an `/etc` which is not that of the machine is not looked at, are a unit test and a kernel test.
- **A machine whose `/etc` is a mount of its own**, and a network file system. The tree of the lab is a directory of an overlay on 5.15 to 7.3.
- **A user directory that is not in files**: LDAP, SSSD, `systemd-homed`. Nothing is written to `/etc` for those accounts.
- **A security module that refuses the change.** The kernels of the lab run none. The hooks are read at the return of the functions that ask them.
