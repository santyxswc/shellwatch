# P3: foreign-code

## Goal

Find a process with privileges that a set-user-ID program, or one with capabilities, gave it, about to run code that somebody other than root controls. Two examples are [CVE-2021-3156 and CVE-2023-4911](../cve.md).

## ATT&CK

- [T1548.001](https://attack.mitre.org/techniques/T1548/001/), Abuse Elevation Control Mechanism: Setuid and Setgid
- [T1574](https://attack.mitre.org/techniques/T1574/), Hijack Execution Flow

## Strategy

Such a program is safe only while nobody but root decides what its code is. Check who controls each file that the process runs code from. The bug does not matter, and there is no list of programs or directories ([ADR 0015](../adr/0015-code-with-given-privileges-must-be-of-root.md), [`foreign.go`](../../internal/app/detect/foreign.go)).

## Technical context

- `security_mmap_file`, for files mapped to be executed: the program, the loader and each library. It is attached twice.
- `security_bprm_creds_for_exec`, for files whose execution is asked for, so that scripts are seen.
- The sensor notes on the task that an execution gave it privileges. The note goes to the processes it creates. It ends with another execution if the real user is root by then or no privilege is left. That keeps `sudo` quiet.
- Reported: a regular file that every user can write, that belongs to someone other than root, or that a group other than that of root can write. The owner of the program that gave the privileges is trusted as well as root.
- The record is made before any of the code runs.

## Blind spots

- Machine code injected into memory, or a page made executable after it was filled.
- A script that an interpreter opens by itself.
- A file with no name handed to a program with capabilities that is not root.
- A program that becomes root in full before it runs the program of the attacker.
- A FUSE file system that says the file is of root. Access control lists are not read.
- Privileges inside a user namespace, such as a set-user-ID program in a rootless container.

See [evasion.md](../evasion.md#the-foreign-code).

## False positives

- A program given capabilities with `setcap` that loads extensions a user installed, such as an interpreter with `cap_net_bind_service`. Look twice: whoever writes the extension has the capability.
- On a mount that maps ids, the owner on disk can differ from the one the kernel uses.

The set-user-ID programs that a system comes with raise nothing. See [exceptions for foreign code](../exceptions.md#exceptions-for-foreign-code).

## Validation

```console
$ make test                    # foreign_test.go
$ make test-vm KERNEL=6.12     # code_kernel_test.go
$ make lab KERNEL=6.12         # the escalations and the benign suite
$ make cve KERNEL=6.12         # two real vulnerabilities; needs Docker
```

- Unit: `TestWhichFilesAreForeignCode`, `TestForeignCodeRaisesAnAlertThatCarriesTheFile`.
- Kernel: `TestCodeThatIsNotOfRootInAPrivilegedProcessIsACriticalFinding`, `TestAFileInMemoryThatTheUserMadeIsForeignCode`, `TestTheSetUserIDProgramsOfTheSystemRunNoForeignCode`.
- Escalations: [`load-own-library`](../../test/corpus/escalations/load-own-library.sh), [`run-own-program`](../../test/corpus/escalations/run-own-program.sh), [`run-own-script`](../../test/corpus/escalations/run-own-script.sh).
- Known miss: [`have-a-shell-read-a-script`](../../test/corpus/escalations/have-a-shell-read-a-script.sh).

## Priority

Always `critical`. A critical alert is always written.

## Response

Assume the code ran and the attacker is root an instant after the alert. From then on the sensor can be stopped, and files and logs on the machine can be changed.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line, from outside this machine if they were forwarded.
2. Read `file.path`, `file.inode`, `file.uid`, `file.gid` and `file.mode`. This is the evidence. A path that starts with `.../` has lost its beginning.
3. Copy that file now, with its owner, mode and times, and take its hash. An exploit may remove it. Do not run it.
4. Identify the process: `process.pid`, `process.entity_id`, `process.executable`, `process.command_line`, `process.real_user.id`, `shellwatch.lineage`, `container.id`. When the file is a program or a script that is being executed, these describe the program that asked for it. In the middle of an execution the executable and arguments can be missing.
5. Isolate the machine from the network, from outside it.
6. Before you kill or reboot, capture memory, processes, open files and connections, then the disk.
7. Find which account wrote the file (`file.uid`) and how that account was reached.
8. Patch the program with the bug. The alert does not say which one gave the privileges: it is `process.executable`, or one of the set-user-ID programs in `shellwatch.lineage`. Rebuild the machine if root was reached, and change the credentials and keys that were on it.
