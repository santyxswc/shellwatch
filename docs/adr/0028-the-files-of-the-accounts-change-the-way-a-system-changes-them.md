---
status: accepted
date: 2026-12-26
---

# The files of the accounts change the way a system changes them, or it is reported

## Context and Problem Statement

Ten detections look at a process: what it has on its standard descriptors, how it became root, what file it runs from, what it puts into the kernel. An intruder who is root for a moment wants to be let in again tomorrow, and the cheapest way is older than any of that: one line in `/etc/passwd`, an empty password in `/etc/shadow`, a rule in `/etc/sudoers.d`. The plan called the next detection "a write to `/etc/passwd` and to sudoers".

The usual rule is a list of programs: `useradd`, `usermod`, `passwd` and `visudo` may write there, and anything else is an alert. A name is the choice of whoever starts the program, a copy of `sed` is not on the list on Monday and `ansible` is on Tuesday, and [ADR 0002](0002-invariants-not-sequences.md) asks for something that holds whatever the technique is.

What is true of the way a system changes the files of its accounts, and false of the way an intruder does?

## Decision Drivers

* An invariant, and not a list of programs. A list of files cannot be avoided: these files are what the system reads to know who is who. It must be short, and in one place.
* The file is known by where it is, whatever path, mount or system call led to it. The tools replace the file at every change, so its inode number is another one each time.
* The change is seen whatever writes: `write`, `pwrite`, a mapping, `io_uring`, `truncate`, a rename, a link.
* The same hooks on the six kernels of the matrix, attached twice ([ADR 0014](0014-every-hook-is-attached-twice-and-checked.md)). The LSM of BPF is not required: most distributions do not start it.
* An administrator at a terminal with `useradd` or `visudo`, a package that adds a system user, a user who changes their own password: nothing above `low`, and nothing at all where that can be had.
* An open that writes nothing is not a change.
* Every open of the machine goes through the hook. What it costs there must be next to nothing.
* It only reports. `-block` refuses nothing because of it.
* The ten detections must say exactly what they said.

## Considered Options

1. Report every write to those files by a program that is not on a list
2. Watch the files by their inode, in the kernel or with fanotify
3. Read the paths that the system calls are given
4. Find the file by where it is in the tree of the kernel, and ask how it was changed
5. Read what the file says after every change

## Decision Outcome

Chosen option: "Find the file by where it is in the tree of the kernel, and ask how it was changed".

The rule is `A1`, `account-change`, the eleventh detection. A stands for accounts: R is a shell that is reached remotely, P a privilege, X an execution, K the kernel, and this one is about the files that say who the accounts of the machine are.

### The invariant

Three things are true of the tools that a system changes these files with, whatever they are called. Each is something that the kernel saw.

**Root does it, with a program that only root can change, from the machine itself.** A process that is not root, a program that somebody else can write to, a process in a container, and a process whose standard input or output is a connection are each `high`.

**The file is never written into.** The tools write a new file next to the old one and give it the name, so that nobody ever reads half a file: `useradd`, `usermod`, `passwd` through PAM, `vipw`, `visudo`, `systemd-sysusers`, `dpkg` and `rpm` all do. A write into the file where it is, a cut, and an open that is only to write are `medium`. So are a symbolic link in its place and a second name for the file in another directory.

**For the four files of the users and the groups, the process holds the lock.** A system has one lock for them: `lckpwdf(3)` and systemd open `/etc/.pwd.lock` to write and lock it, and the tools of shadow also make `/etc/passwd.lock` as a link to a file of their own. A new file that is given the name by a process that took neither is `medium`. That is what `sed -i`, an editor and `mv` do. With the lock, **nothing is raised**.

The files of sudo and of doas have no lock that every tool takes. `visudo` and a package leave a new file under the name, and that is `low`: it is told every time, because few changes matter more, and because it is also what an intruder with care does.

### The files

The list is in one place, [`account.go`](../../internal/domain/account.go) of the domain, and the kernel side knows none of it.

| File | What it is to the accounts |
| --- | --- |
| `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` | Who the users and the groups are, and how they prove it. The lock is for these four |
| `/etc/sudoers`, every file of `/etc/sudoers.d`, `/etc/doas.conf` | Who may become root |
| `/etc/.pwd.lock`, and `passwd.lock`, `shadow.lock`, `group.lock`, `gshadow.lock` | The locks. Taking one is noted for the process, and raises nothing |

`sudo` reads every file of `sudoers.d` but those whose name has a dot in it or ends in `~`. Packages and editors use such names for the file they are still writing, so a change to one raises nothing, unless the file has another name too.

Left out, each for a reason:

* **`/root/.ssh/authorized_keys`**, and that of any other user. It lets somebody in as much as a line of `passwd` does. But it belongs to its user, appending to it is how it is meant to be changed, `ssh-copy-id` and every provisioning tool do exactly that, and where it is depends on `AuthorizedKeysFile` and on the home of each user. None of the three statements above holds for it, so it would be another rule with another invariant. It is a known gap, and a script of the corpus measures it.
* **`/etc/pam.d`**. A line there lets everybody through. Packages rewrite those files, some in place, and what they do was not measured. It needs a third directory in the kernel side and measurements that were not made.
* **`/etc/ld.so.preload`**. It is not about who may log in: it is code that every program loads, which is the subject of P3. The kernel side reports the change, because the file is in `/etc`, and the rule drops it.
* **The rules of polkit** in `/etc/polkit-1/rules.d` and the units of systemd. They give root too. They are other directories, written by other tools, and not measured.

### How a file is found

The kernel side notes one address when it starts: the entry of the root directory of the first process of the machine. A file is in `/etc` when the directory it is in is named `etc` and the directory above that is that root. It is in `/etc/sudoers.d` one step further down. Two or three addresses are compared and at most two short names are read. No path is built and no inode number is kept.

The entries of a file system are the same whatever leads to them: another mount of it, a bind mount, `/proc/PID/root`, a symbolic link to the directory, a container that was given the `/etc` of the host. A container has an `/etc` of its own on a file system of its own, and its entries are others, so `adduser` in an image raises nothing and costs nothing.

The kernel side reports **every** change in those two directories, with the name of the file, and the engine keeps the ones that are on the list. A file with another name in `/etc` costs one event that is dropped.

### How a change is seen

Seven hooks, each attached twice. They are functions of the kernel where its security modules are asked, traced with `fexit`: no LSM of BPF is needed, and a change that a security module refused is not reported.

| Hook | What it sees | What it reports |
| --- | --- | --- |
| `security_file_open`, at its return | Every open that can write, by any system call, `io_uring` and `open_by_handle_at` among them. Left at once when the open cannot write | A file that the open made, and an open that is only to write, at once. An open that can also read is noted down |
| `locks_remove_file` | The last reference to an open file goes away. Left at once while no file of the two directories is noted down | The file that was noted down, if the time of its last change or its length is another: it was written |
| `security_mmap_file`, at its return | A file that was noted down is mapped so that memory goes to the file | A write, at once: writing to memory is no system call, and some file systems do not note the time of it |
| `security_inode_rename`, at its return | A name in the two directories goes to another file, or two names swap | The name, and the name that the file had |
| `security_inode_link`, at its return | A file gets one more name in the two directories, or a file of them gets a name somewhere else | The name and the other name |
| `security_inode_symlink`, at its return | A symbolic link is made in the two directories | The name and where it leads |
| `vfs_truncate`, at its return | A file of the two directories is cut by its path, with no open. Only when the kernel did it | The cut |

**An open that writes nothing is not reported.** The tools of shadow open `/etc/passwd` to read and write, lock it, read it, and write a new file somewhere else. That open is noted down and compared when it is closed: nothing changed, nothing is said. This is why there is a hook on the close, and it is the only reason. An open that is only to write cannot be the open of a tool that reads the file, so it is told when it happens, written or not: waiting would let a process keep the file open and never be told.

**The second name.** `vipw` keeps the file that was there under a second name, `passwd-`, as a copy, and under the lock that raises nothing. From then on the engine knows that the file with that identity is `/etc/passwd`, and a write under the other name is a write into it. Once the name `passwd` goes to the new file, the copy is only a copy.

### How bad

| What happened | Severity |
| --- | --- |
| A new file is given the name of one of the four files of the users and groups, by a process that took the lock | nothing |
| The same file gets a second name next to it, under the lock, as a copy is kept | nothing |
| A change to a file of `sudoers.d` whose name `sudo` does not read | nothing |
| An open to read and write that changes nothing | nothing |
| There is a new file under `sudoers`, `doas.conf` or a name of `sudoers.d`: given the name, or made there | `low` |
| A new file is given the name of one of the four files, and the process took no lock | `medium` |
| The file is written where it is, cut, mapped to be written, or opened only to write | `medium` |
| The name becomes a symbolic link, or the file gets a name in another directory, or a second name next to it with no lock | `medium` |
| Any change to a file of the list, also one under the lock that would raise nothing, when the process is not root, its program can be changed by somebody other than root, it is in a container, or its standard input or output is a connection | `high` |
| A change that by itself raises nothing, by a process of an incident that is open | `low`, and it joins the incident |

A change by a process of an incident joins it, as with every other rule ([ADR 0008](0008-one-alert-per-incident.md)): a shell on a connection that then adds an account is one incident with two rules, and the level of the incident is that of the shell. `low` and `medium` alerts that say exactly the same are counted after the third ([ADR 0020](0020-equal-alerts-are-counted-after-the-third.md)); the path of the file is part of what must be the same.

An exception names the program that makes the change, by the identity of its file ([ADR 0009](0009-exceptions-by-file-identity.md)). `baseline` proposes none.

### What it does not change

* `-block` refuses nothing because of this rule.
* The ten detections say what they said: the replays of the repository are byte for byte the same in the three formats.
* The format of the recordings stays at version 7, which was not released. It gains one kind of event, `account`. An older recording has none and reads as before.

### ATT&CK

[T1136.001](https://attack.mitre.org/techniques/T1136/001/), Create Account: Local Account. [T1098](https://attack.mitre.org/techniques/T1098/), Account Manipulation: a password that is changed or emptied, a user id that becomes 0, a user who is put in a group. [T1548.003](https://attack.mitre.org/techniques/T1548/003/), Sudo and Sudo Caching, whose page names `/etc/sudoers` and `/etc/sudoers.d`. The sensor does not read the file, so it cannot say which of the three a change is: the alert carries all three. [T1098.004](https://attack.mitre.org/techniques/T1098/004/), SSH Authorized Keys, is not claimed: those files are left out.

### Consequences

* Good, because `useradd`, `userdel`, `groupadd`, `gpasswd`, `usermod`, `chpasswd`, `chage`, `passwd`, `vipw` and `systemd-sysusers` raise nothing, and no program is named to get there. Measured with the real tools.
* Good, because the one-liners of every guide, `echo >> /etc/passwd` and `sed -i`, are told whatever program runs them, and through any path.
* Good, because the file is found after any number of replacements, and through a mount, `/proc` or a container that has the directory.
* Good, because an open that does not write costs two comparisons, and a container that changes its own accounts costs nothing more.
* Bad, because **the sensor does not read the file**. An intruder who is root and uses `useradd -o -u 0` at a terminal, or writes a program that takes the lock and renames, is not told: that is exactly what an administrator does. What is known is who changed the file and how, and not what it says now.
* Bad, because a careful intruder gets `low` for a rule in `sudoers.d`: the same as `visudo`.
* Bad, because a tool that takes no lock is `medium` every time it runs, until an exception names it: an editor run by root on `/etc/passwd`, the `adduser` of BusyBox, a configuration tool that writes the file itself.
* Bad, because a write through an open that can also read is found only when the file is closed, by its time and its length. A process that never closes it is not told, and neither is one that keeps the length and puts the time back. Measured.
* Bad, because a file that was already open for writing, or that already had a second name, when the sensor started is not followed.
* Bad, because an `/etc` that is a mount of its own is not recognised, and neither is the `/etc` of the machine when the sensor cannot see its first process. The sensor does not say so.
* Bad, because root's `authorized_keys`, `/etc/pam.d` and the rules of polkit are not looked at.
* Bad, because it adds fourteen programs to the kernel side, and six of them run where every process goes: at every open, at the last close of a file and at every mapping. Each takes between 54 and 117 ns on kernel 7.3, about 5 µs for each program that starts ([what it costs](../performance.md#the-programs-that-look-at-the-files-of-the-accounts)).
* Bad, because a change that both copies of a hook miss is not counted. For the life of a process a third program counts what both missed ([ADR 0014](0014-every-hook-is-attached-twice-and-checked.md)); these hooks have none.

## Pros and Cons of the Options

### Report every write by a program that is not on a list

* Good, because it is what most rules of this kind do, and it is easy to explain.
* Bad, because the name of a program is chosen by whoever starts it.
* Bad, because the list is never finished: every configuration tool, every package manager and every script of a cloud image changes these files.
* Bad, because the tools on the list do what they are told. `useradd -o -u 0` is on it.

### Watch the files by their inode

* Good, because one comparison of a number is all it costs.
* Bad, because every tool of the system replaces the file. After the first `useradd` the number that is watched is that of a file that nobody reads.
* Bad, because a new file in `sudoers.d` has a number that nobody knew.
* Bad, because fanotify gives a path or a handle and no process tree, and needs a second channel next to the ring.

### Read the paths that the system calls are given

* Good, because the tracepoints of system calls are the same on every kernel.
* Bad, because the path is what the process wrote: relative, through a symbolic link, through `/proc/self/root`, through another mount. Each is a way around a comparison of strings.
* Bad, because the path is read from the memory of the process, which can change it after it is read.
* Bad, because `io_uring` opens and writes with no system call of its own, and a mapping writes with none at all.
* Bad, because an attempt is reported like a change.

### Find the file by where it is, and ask how it was changed

* Good, because every fact is one that the kernel established: which entry of which directory, opened how, by whom, and whether it is another file afterwards.
* Good, because it names no program.
* Bad, because it needs a hook on every open and on every close, and a table of the opens that are being followed.
* Bad, because it knows how a file was changed and not what was put in it.

### Read what the file says after every change

* Good, because "a second account with user id 0" and "a user with no password" are invariants of their own, and they would close the largest gap of this decision.
* Bad, because the sensor would open the files of the passwords of the machine, and after it has given up its privileges ([ADR 0019](0019-the-sensor-gives-up-its-privileges-once-it-watches.md)) it cannot.
* Bad, because a recording would not replay to the same alerts: the file is not in it.
* Bad, because the format of sudoers is a language. It is left for a later decision, which can build on the events of this one.

## More Information

**Hooks that were tried and left.**

* `security_path_truncate` is in none of the six kernels of the matrix: they are built without `CONFIG_SECURITY_PATH`. `security_file_truncate` exists only from 6.6. So a cut by path is taken at the return of `vfs_truncate`, which is entered before the kernel checks that the process may write: only a return of zero is reported. A cut through a descriptor needs an open for writing, and is seen as any write is.
* `vfs_write` and `security_file_permission` see every write and every read of the machine. `io_uring` does not go through `vfs_write`, and a mapping goes through neither.
* The LSM of BPF would give the same functions as hooks that can also refuse. It has to be named in the `lsm=` parameter of the kernel, and most distributions do not. The same functions are traced instead.
* `bpf_d_path` builds a path as the calling process sees it, and is allowed in few hooks. A path is not needed.

**Before Linux 6.5** an overlay opens the file below it with the path of the file above. The same open comes to the hook twice, and the second one is known by its inode, which is not that of the name. The virtual machines of the tests have an overlay as their root, so this is measured on 5.15 and 6.1.

**The time of the last change** has had three names in `struct inode`: `i_mtime` until 6.6, `__i_mtime` from 6.7, and `i_mtime_sec` with `i_mtime_nsec` from 6.11. The kernel side reads whichever is there. The first and the third are on the kernels of the matrix. The second is on none of them, and was not run. The time is kept by the clock of the kernel that ticks, so a write of the same length in the same tick as the change before it is not told apart either.

**The tests change no account of any machine.** The sensor can be told to take the root directory of another process for that of the machine. The tests start a process whose root is a tree they made, with an `/etc` of its own, and everything they change is under it. The real tools run with that tree as their root, in the throwaway virtual machines only.

The detection is [A1](../detections/A1-account-change.md). What gets past it is in [evasion.md](../evasion.md#the-files-of-the-accounts), and the scripts are [the edits](../accounts.md).
