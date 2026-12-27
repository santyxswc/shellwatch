# X1: nameless-program

## Goal

Find a process that runs a program whose file is in no directory: one that lives only in memory, or one that was removed, or never given a name, before it was executed. Nobody can go and look at such a file, no scanner of files ever sees it, and nothing of it is left when the process ends. Implants are loaded this way so that there is nothing to find afterwards.

## ATT&CK

- [T1620](https://attack.mitre.org/techniques/T1620/), Reflective Code Loading
- [T1070.004](https://attack.mitre.org/techniques/T1070/004/), Indicator Removal: File Deletion

## Strategy

When a program is executed, ask the kernel how many names its file has. Zero is the finding. The path that was asked for, the name of the process and the place of the file do not decide ([ADR 0026](../adr/0026-a-program-that-runs-is-a-file-with-a-name.md), [`nameless.go`](../../internal/app/detect/nameless.go)).

## Technical context

- Read at exec (`sched_process_exec`), from the file that the new image runs, on every kernel of the matrix in the same way.
- The count of names is that of the inode. It is zero for a file of `memfd_create`, for one opened with `O_TMPFILE` and never linked, and for one that was removed while a descriptor held it.
- The entry the file was opened through must also be out of the table of names of the kernel. A file system that says zero for a file that is there, as some made with FUSE do, raises nothing.
- A file of `memfd_create` is its own parent: no directory was ever above it. That is how `high` is told from `medium`.
- The program that asked is the one the process was running when it called `execve`. The alert names it in `shellwatch.asked_by`, with the inode of its file.
- The file is the same one the process already ran, by identity and size: nothing is raised. That is a daemon that runs `/proc/self/exe` again after an upgrade replaced its file.
- The file has the size of the program that asked, and only root can change that program: `low`. That is runc or crun, which run a copy of themselves before they go into a container.
- The alert joins the incident of its process and of what it descends from. With a shell on a connection it is one incident with `R1` and `X1`.
- The event of an execution also says the kind of file system of the file, and the owner and mode of its directory. No rule reads them yet. They are in a recording, so that a rule about places can be measured before it is written.
- With `-block` nothing is refused because of this rule.

## Blind spots

- A script that an interpreter reads from memory or from its standard input. What is executed is the interpreter.
- The dynamic loader, executed by its name and told to load a file in memory.
- Code that a running process maps from a file in memory, with no execution.
- A file that is removed once the program runs.
- A file in `/dev/shm`, `/tmp` or any other directory in memory, with its name.
- A program that is made as long as the program of root that asks for it: `low` instead of `high`.
- A process that already ran from such a file when the sensor started.
- A process whose creation was lost has no known asker. The alert comes, without `asked_by`, and the two quiet cases above cannot be told.

See [evasion.md](../evasion.md#the-nameless-program).

## False positives

- runc and crun, when they run a copy of themselves from memory before they go into a container. runc 1.6.1 was measured: as root it uses a read-only mount of its own and raises nothing, and without root it uses a file in memory. runc 1.1.12 and crun, by their source, also try a read-only mount first and fall back to the file in memory, then to a file that is never named or is removed. It happens on every container that is started and on every `exec` into one. The alert is `low` and is counted after the third.
- systemd keeps its executor open by a descriptor, by its source. After an upgrade of systemd, and until `systemctl daemon-reexec`, the services that it starts run a file that was removed: `medium`. This was read and not measured.
- A program that starts a helper and removes its file at once, as some installers do: `medium`, or nothing, depending on which came first.
- Just-in-time compilers and language runtimes that execute what they wrote to a file of `memfd_create`. None was seen in the lab.

Write an [exception](../exceptions.md#exceptions-for-a-nameless-program) that names the program that asked, where it does it.

## Validation

```console
$ make test                    # nameless_test.go
$ make test-vm KERNEL=6.12     # nameless_kernel_test.go
$ make lab KERNEL=6.12         # the attack corpus and the benign suite
```

- Unit: `TestWhichExecutionsOfAFileWithNoNameAreAFinding`, `TestTheAlertOfX1NamesTheProgramThatAsked`, `TestAFileWithNoNameOnAConnectionJoinsTheIncidentOfTheShell`, `TestAnExceptionForX1NamesTheProgramThatAsked`, `TestACopyOfTheSameProgramIsCountedAfterTheThirdThoughItsFileIsAnotherEachTime`.
- Kernel: `TestAProgramWithNoNameIsFoundWhenItIsExecuted`, `TestACopyOfTheProgramThatAskedIsLow`, `TestAProgramThatRunsItselfAgainAfterItsFileWasRemovedRaisesNothing`, `TestWhatRunsFromMemoryWithoutBeingExecutedRaisesNothing`, `TestAProgramInADirectoryOfEverybodyRaisesNothing`, `TestAFileRemovedWhileItIsBeingExecutedIsSeenWithANameOrAsRemoved`.
- Must alert: [`memfd-implant`](../../test/corpus/shells/memfd-implant.sh), and with `R1` in one incident [`python-memfd`](../../test/corpus/shells/python-memfd.sh) and [`python-unlinked-shell`](../../test/corpus/shells/python-unlinked-shell.sh).
- Benign: [`build-and-run-test`](../../test/corpus/benign/build-and-run-test.sh), [`reexec-after-upgrade`](../../test/corpus/benign/reexec-after-upgrade.sh), [`self-copy-in-memory`](../../test/corpus/benign/self-copy-in-memory.sh).

## Priority

- `high`: the file was never in a directory. It is one of `memfd_create`.
- `medium`: the file had no name when it was executed. It was removed, or never given one.
- `low`: either of them, when the file has the size of the program that asked and only root can change that program.

`low` and `medium` alerts that say exactly the same are written three times and then only counted ([alerts.md](../alerts.md#the-same-alert-again)). In an incident with another rule the severity of the line is the highest of the incident.

## Response

The file exists for as long as a process runs it or holds it open. Killing the process first destroys the only copy.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line. Keep the copy on another machine.
2. Read `shellwatch.reasons`. Then `shellwatch.asked_by`, which is the program that asked, and `process.command_line`, `process.user.id`, `shellwatch.lineage` and `container.id`. `shellwatch.image` is the label of a file in memory, or the name the file had, and both are the choice of whoever made it.
3. Is `shellwatch.asked_by` a container runtime, or a program known to do this? Compare `inode` with the file on disk: `stat -c %i` of the path. If it is, and the alert is `low`, write an exception or stop here.
4. If not, copy the program before anything else, as root: `cp /proc/PID/exe evidence`, with `process.pid`. Take its hash. Do not run it.
5. Record what the process has: `/proc/PID/maps`, `/proc/PID/fd`, `/proc/PID/environ`, its connections, and its memory if you can.
6. Isolate the machine or the container from the network, from outside it where possible. Keep it running.
7. Find what brought the file: the processes of `shellwatch.lineage`, and what they downloaded or received. Look for the same lineage in earlier lines.
8. Then stop the process. Find how it is started again: a service, a cron job, or a program that was changed.
9. Treat a later alert of P1 to P5 in the same incident as a machine that is taken.
