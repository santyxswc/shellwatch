# A1: account-change

## Goal

Find a process that changes the files that say who may log in to the machine and who may become root, in a way that the tools of a system do not. One line in `/etc/passwd`, an empty password in `/etc/shadow` or a rule in `/etc/sudoers.d` lets an intruder back in after everything else was cleaned.

## ATT&CK

- [T1136.001](https://attack.mitre.org/techniques/T1136/001/), Create Account: Local Account
- [T1098](https://attack.mitre.org/techniques/T1098/), Account Manipulation
- [T1548.003](https://attack.mitre.org/techniques/T1548/003/), Abuse Elevation Control Mechanism: Sudo and Sudo Caching

The sensor does not read the file, so the alert cannot say which of the three the change is.

## Strategy

When a file of the accounts changes, ask who did it and how. The tools of a system are root, run from a program that only root can change, never write into the file but give its name to a new one, and for the files of the users and groups they hold the lock of the accounts while they do. A change that is all of that raises nothing. Anything else is the finding. No program is named ([ADR 0028](../adr/0028-the-files-of-the-accounts-change-the-way-a-system-changes-them.md), [`account.go`](../../internal/app/detect/account.go)).

## Technical context

- The files are `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`, every file of `/etc/sudoers.d` that `sudo` reads, and `/etc/doas.conf`. The list is in [`account.go`](../../internal/domain/account.go) of the domain, and nowhere else.
- A file is found by where it is: in a directory named `etc` in the root directory of the first process of the machine. Not by its path and not by its inode. It is the same file through another mount, `/proc/PID/root`, a symbolic link to the directory, or a container that has the directory of the host. The `/etc` of a container is another one, and is not looked at.
- Seen at the return of `security_file_open`, `security_mmap_file`, `security_inode_rename`, `security_inode_link`, `security_inode_symlink` and `vfs_truncate`, and at `locks_remove_file`, each attached twice. A change that the kernel or one of its security modules refuses is not reported.
- `shellwatch.account.how` says what happened. `renamed`: the name went to another file. `opened`: the file was made (`created`), or opened only to write (`write_only`). `written`: an open that can also read was closed and the file had changed, or it was mapped to be written through memory (`mapped`). `cut`: `truncate` by path. `linked`: a file that exists got this name. `linked-out`: the file got a name in another directory. `symlinked`: the name became a symbolic link.
- An open to read and write that changes nothing is not reported. The tools of shadow open the file that way to lock it.
- The lock of the accounts is `/etc/.pwd.lock`, opened to write, or `passwd.lock`, `shadow.lock`, `group.lock` or `gshadow.lock` made as a link. A process that did either holds it for this rule until it ends.
- A file of the list that gets a second name next to it, as `vipw` keeps `passwd-`, is remembered by its identity. A write under the other name is a write into the file, until the name of the list goes to another file.
- For a write that is found when the file is closed, the process of the alert is the one that opened the file. It may have ended by then.
- A process in a container, a process that is not root, a program that somebody other than root can change, and a connection as standard input or output: any change to a file of the list is `high`.
- The alert joins the incident of its process and of what it descends from. A change that raises nothing by itself is `low` when its process belongs to an incident.
- With `-block` nothing is refused because of this rule.

## Blind spots

- **What the file says.** The sensor knows who changed it and how, and never reads it. `useradd -o -u 0` at the terminal of root is `useradd`. So is any program of root that takes the lock and gives the name to a new file.
- A write through an open that can also read, by a process that never closes the file, or that keeps the length of the file and puts its time back.
- A file that was open for writing, or had a second name, before the sensor started.
- The files that are not on the list: the `authorized_keys` of root and of every user, `/etc/pam.d`, `/etc/ld.so.preload`, the rules of polkit, the units of systemd.
- An `/etc` that is a mount of its own, and the `/etc` of the machine when the sensor cannot see its first process: a container without the process namespace of the host. Nothing is reported, and the sensor does not say so.
- A change made from another system: the disk mounted elsewhere, an image that is built with the account in it.
- A rename that the file system fails after the kernel allowed it is reported though it did not happen.
- A lost event. One that did not fit in the ring is counted and reported as a loss. One that both copies of a hook missed, because the kernel skipped them, is not counted.

See [evasion.md](../evasion.md#the-files-of-the-accounts).

## False positives

- `visudo`, and a package that brings a file for `sudoers.d`: `low`, every time, and counted after the third when everything is the same. `visudo` was measured. `dpkg` writes `name.dpkg-new` and renames it, and `rpm` does the same with a name of its own: read in their sources and not measured.
- An administrator who edits `/etc/passwd` or `/etc/group` with an editor, with `sed -i` or with a script: `medium`. `vipw` and `vigr` are the tools for that, and raise nothing.
- A configuration tool that writes the files itself and takes no lock: `medium`. The modules of Ansible that call `useradd`, `usermod` and `visudo` raise what those raise. Not measured.
- The `adduser` of BusyBox, on a host that is Alpine: `medium`. It makes `/etc/passwd+` and renames it, and does not take the lock of the accounts. Read in its source and not measured.
- cloud-init, which writes `/etc/sudoers.d/90-cloud-init-users` at the first boot: `low` for the new file. Read in its source and not measured.
- A container that is given the `/etc` of the host and manages its users, as some management tools do: `high`.
- A program of a user, or one that is set-user-ID and changes these files as an ordinary user would not be allowed to: `high`. `passwd` is set-user-ID, runs as root when it writes, and raises nothing: measured.

Write an [exception](../exceptions.md#exceptions-for-the-files-of-the-accounts) that names the program that makes the change, where it does it.

## Validation

```console
$ make test                    # account_test.go
$ make test-vm KERNEL=6.12     # accounts_kernel_test.go
$ make lab KERNEL=6.12         # the edits, with the attack corpus and the benign suite
```

- Unit: `TestWhichChangesToTheAccountsAreAFinding`, `TestTheAlertOfA1CarriesTheChange`, `TestAProcessThatTookTheLockChangesTheAccountsInSilence`, `TestTheLockOfTheToolsOfShadowCounts`, `TestAWriteUnderAnotherNameOfAFileOfTheAccountsIsAWriteIntoIt`, `TestANameThatLooksLikeALockIsNotOneWhenItIsOfAFileOfTheAccounts`, `TestAChangeUnderTheLockByAProcessOfAnIncidentJoinsIt`, `TestAChangeFromAContainerIsHigh`, `TestAnExceptionForTheAccountsNamesTheProgramThatChangesThem`, `TestTheSameChangeAgainIsCountedAndNotTold`, `TestRoleOfAFile`.
- Kernel: `TestAChangeToAFileOfEtcIsReportedHoweverItIsMade`, `TestAnOpenThatWritesNothingIsNotReported`, `TestAFileOfEtcIsFoundByWhereItIsWhateverPathLedThere`, `TestAnEtcThatIsNotThatOfTheMachineIsNotReported`, `TestAChangeThatTheKernelDoesNotAllowIsNotReported`, `TestAFileThatIsHeldOpenIsReportedWhenItIsClosed`, `TestAWriteThatPutsTheTimeBackIsMissed`, `TestTheSameChangeAgainIsReportedAgain`, `TestAChangeIsReportedOnceByWhicheverCopyOfItsHookRuns`, `TestAChangeToTheAccountsRaisesAnAlertByHowItWasMade`, `TestAChangeToTheAccountsOnAConnectionJoinsItsIncident`, `TestAnExceptionForTheProgramSilencesAChangeToTheAccounts`, `TestASensorThatRefusesLetsTheAccountsBeChanged`.
- Must alert: [`append-root-account`](../../test/corpus/accounts/append-root-account.sh), [`python-append-account`](../../test/corpus/accounts/python-append-account.sh), [`sed-in-place`](../../test/corpus/accounts/sed-in-place.sh), [`rename-over-shadow`](../../test/corpus/accounts/rename-over-shadow.sh), [`hard-link-then-write`](../../test/corpus/accounts/hard-link-then-write.sh), [`proc-root-path`](../../test/corpus/accounts/proc-root-path.sh), [`python-mmap-write`](../../test/corpus/accounts/python-mmap-write.sh), [`sudoers-append`](../../test/corpus/accounts/sudoers-append.sh), [`shell-on-a-connection`](../../test/corpus/accounts/shell-on-a-connection.sh), and as `low` [`sudoers-drop-in`](../../test/corpus/accounts/sudoers-drop-in.sh). The rest are in [accounts.md](../accounts.md).
- Benign: [`useradd-userdel`](../../test/corpus/accounts/useradd-userdel.sh), [`passwd-own-password`](../../test/corpus/accounts/passwd-own-password.sh), [`sysusers-system-user`](../../test/corpus/accounts/sysusers-system-user.sh), [`vipw-edit`](../../test/corpus/accounts/vipw-edit.sh), and six more.

No test changes an account of the machine it runs on. The files are those of a tree that the test makes, and the sensor is told to take it for the machine ([accounts.md](../accounts.md#the-tree)).

## Priority

- `high`: the process is not root, runs a program that somebody other than root can change, is in a container, or has a connection as its standard input or output.
- `medium`: the file was written where it is, cut, mapped, opened only to write, made a symbolic link or given a name elsewhere. Or one of the four files of the users and groups got a new file with no lock taken.
- `low`: there is a new file under `sudoers`, `doas.conf` or a name of `sudoers.d`. Or a change that raises nothing by itself, by a process of an incident.

`low` and `medium` alerts that say exactly the same are written three times and then only counted ([alerts.md](../alerts.md#the-same-alert-again)). The path of the file is part of what must be the same.

## Response

The alert says that the file changed and how. It does not say what it says now: read it.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line.
2. Read `shellwatch.reasons` and `shellwatch.account`: the file, how it was changed, and the other name when there is one. Then `process.command_line`, `process.user.id`, `shellwatch.lineage`, `shellwatch.stdio` and `container.id`.
3. Compare the file with its last copy: `/etc/passwd-`, `/etc/shadow-`, `/etc/group-`, `/etc/gshadow-`, a backup, or the configuration management. Look for a second account with user id 0, an account with an empty password or one that was unlocked, a shell where there was `nologin`, a new member of `wheel`, `sudo` or `root`, and in the files of sudo a rule with `NOPASSWD` or for a user that should have none.
4. Is it a change that somebody made on purpose, with a tool that is known to make it there? If it is, write an exception or stop here.
5. If not, undo the line by hand or from the copy, with `vipw` or `visudo`. Keep the file as it was found.
6. Look at who is logged in and at the sessions that were opened since `@timestamp`: the account may have been used already. End them.
7. For `linked-out` and `symlinked`, find the other name: `file.inode` is the file, and `find / -xdev -inum` gives its names. Remove the one that should not be there.
8. Find how the process came to be root: the processes of `shellwatch.lineage`, and earlier lines of R1, R2 and P1 to P5 in the same incident. The account is how they meant to come back, and not how they got in.
