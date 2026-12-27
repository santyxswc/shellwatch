---
status: accepted
date: 2026-12-26
---

# A program that runs is a file with a name

## Context and Problem Statement

Seven detections look at two things: a shell on a connection, and root that the rules do not give. An intruder who has neither yet still has to run a program of their own. The plan called the next detection "execution from `/tmp` and from memfd": report a program that runs from a temporary directory, or from an anonymous file in memory.

Those are two different statements. The second is about what the file is. The first is about where it is, and a place is a list: `/tmp`, `/dev/shm`, `/var/tmp`, `/run/user`, and then every directory that somebody forgot. [ADR 0002](0002-invariants-not-sequences.md) asks for something that holds whatever the technique is.

What is true of every program that a system runs in its ordinary work, and false of one that was loaded so that nobody finds it?

## Decision Drivers

* An invariant, and not a list of directories or of system calls.
* Compilers, test runners and installers run what they wrote a moment ago, from wherever they wrote it. They must stay quiet with no configuration.
* A container runtime that copies itself must not be `high` every time a container starts.
* No new hook if an existing one can read it: every hook costs two copies and a check ([ADR 0014](0014-every-hook-of-the-life-of-a-process-is-attached-twice-and-checked.md)).
* A recording must replay to the same alerts.
* The seven detections must say exactly what they said.

## Considered Options

1. Report an execution from a temporary directory, or from a file system that lives in memory
2. Watch `memfd_create` and what is done with its descriptor
3. Report an execution of a file that has no name in any directory
4. The third, and the place of the file as one more reason inside an incident that is already open

## Decision Outcome

Chosen option: "Report an execution of a file that has no name in any directory".

**The invariant.** A program that runs is a file that somebody could go and look at. The kernel counts the names of every file. When a program is executed and the count of its file is zero, that is the finding. It is the eighth detection, `nameless-program`, or X1.

**What the kernel says.** It is read when an execution ends, at the hook that already reports it (`sched_process_exec`), from the file of the new image:

* The count of names of the inode is zero. That is so for a file of `memfd_create`, for one opened with `O_TMPFILE` and never linked, and for one that was removed while a descriptor held it. A file that lost one name and has another is not zero.
* The entry that the file was opened through is not in the table of names of the kernel. The kernel takes an entry out when its name is removed, and never puts in that of a file that had none. This second fact is there for file systems that say zero for a file that is there, as some made with FUSE do.
* The entry is its own parent. That is a file that no directory was ever above: one of `memfd_create`. It tells `high` from `medium`.

The six kernels of the matrix give the same answers: the eight ways of `TestAProgramWithNoNameIsFoundWhenItIsExecuted` are the same on 5.15, 6.1, 6.6, 6.12, 6.18 and 7.3. The path does not matter. The file is found when it is executed through `/proc/self/fd`, and when it is executed by its descriptor with an empty path.

**No new hook, and no new kind of event.** The hook of executions is already attached twice and checked. The event of an execution gets two flags and three numbers: the kind of file system of the file, and the owner and the mode of its directory. The format of a recording stays 7, and a recording from before reads as it did: a file that says nothing about its names has them.

**Who asked.** The process table now keeps, for each process, the program that it was running before its last execution. That is the program that called `execve`. An alert of X1 names it, as `asked_by`, and an [exception](../exceptions.md#exceptions-for-a-nameless-program) for X1 names it too: the file with no name has no path to write, and it is another file every time.

**How bad.**

* `high`: the file was never in a directory.
* `medium`: the file had no name when it was executed. It was removed, or never given one.
* `low`: either, when the file has the size of the program that asked and only root can change that program. That is a program that runs a copy of itself, which runc and crun do so that a container cannot write to the program of the machine. The size is the same evidence as in [ADR 0022](0022-a-copy-of-a-shell-is-told-by-its-size.md), with the same weakness.
* Nothing: the file is the one that the process was already running, by identity and by size. A daemon that runs `/proc/self/exe` again after an upgrade replaced its file runs nothing new.
* Nothing: a thread of the kernel.

Equal `low` alerts are counted after the third, as [ADR 0020](0020-equal-alerts-are-counted-after-the-third.md) says. For this alert the file that must be equal is the program that asked, because the copy is another file every time.

**Incidents.** The alert joins the incident of its process and of what it descends from ([ADR 0008](0008-one-alert-per-incident.md)). A shell on a connection that runs from memory is one incident with both rules.

**Refusing.** `run -block` refuses nothing because of this rule. Nothing was added to the programs that refuse.

**ATT&CK.** [T1620](https://attack.mitre.org/techniques/T1620/), Reflective Code Loading, whose page names anonymous files that are only in memory, and [T1070.004](https://attack.mitre.org/techniques/T1070/004/), File Deletion under Indicator Removal. Both are of the tactic that the site now calls Stealth, TA0005. T1027.011, Fileless Storage, is not claimed: it is about where data is kept, and a file that is kept in `/dev/shm` with a name is not reported.

### The temporary directory

It is not reported, alone. These are the reasons, and the numbers behind them.

A file in `/tmp` has a name. It can be listed, read, copied and hashed, by a person and by any tool that scans files. The intruder who leaves a program there has left evidence. That is the opposite of the file with no name, and one rule for both would say two things with one word.

The place is also where honest programs run from. A compiler writes a test program and runs it. `go test` and `go run` execute every binary they build from a directory under `/tmp`: the kernel tests of this repository are run that way. An installer unpacks itself and runs the parts. On a machine where people work, every program that a user builds or installs for themselves is in a directory that is not of root. A rule about the place has to be given a list of these, and then it is the list that detects.

The lab counts where the file of every execution is, while the corpus and the suite run on kernel 6.12 (`make lab KERNEL=6.12`, in the log of `TestScenarios` and of `TestTechniques`):

| | Ordinary scenarios | Attack techniques |
| --- | --- | --- |
| Executions | 401 | 372 |
| Asked for by a path below `/tmp`, `/var/tmp`, `/dev/shm` or `/run/user` | 4 | 7 |
| Of a file on a file system in memory | 3 | 2 |
| Of a file with no name | 2 | 3 |
| Of those, never in a directory | 1 | 2 |

A rule about the place would have spoken 4 times in the first column: about a test program that was just compiled, a daemon that was copied there, and two set-user-ID programs that a scenario copies to try them. In the second column it would have spoken 7 times, each in a technique that the first or the second detection already reports: the compiled shells and the copies of a shell under another name. None of the six techniques that get past the sensor runs anything from a temporary directory. So the place would have added four alerts to explain and found nothing new.

The file with no name spoke 3 times in the second column, once about a technique that nothing else reports. In the first column it spoke about the two scenarios that were written to look like it: the daemon that runs itself again, which raises nothing, and the program that copies itself, which is `low` and has its exception.

The file system does not say the place either. `/tmp` is in memory on many machines and on disk in this lab, and `/dev/shm` is in memory everywhere.

These numbers are small, and they are from a lab that runs as root, where nothing belongs to a user. They do not say how often an ordinary machine runs a program from a temporary directory. They say what each rule would have added in this lab, and no more. The fields are in every recording from now on, so the rate on a machine in use can be counted from one, before anybody writes a rule about it.

What is left for later is option 4: inside an incident that another rule opened, a program that runs from a directory that anybody can write to, or that belongs to nobody of the system, is worth a line. It is not built. It needs the measurement above first.

### Consequences

* Good, because it is one fact that the kernel keeps for its own use. There is no list of directories, of system calls or of names.
* Good, because it does not matter how the file got there or how the execution was asked for.
* Good, because the implant that uses no shell, which the first two detections call out of scope, is reported when it is loaded this way: `memfd-implant` in the corpus.
* Good, because building and running from a temporary directory, and running itself again after an upgrade, raise nothing.
* Good, because everything comes from the events, so a recording replays to the same alerts.
* Neutral, because the event of an execution is 16 bytes longer.
* Bad, because an interpreter is a program with a name. A script that it reads from memory, or from its standard input, is not seen, and that is the cheapest way around.
* Bad, because the dynamic loader can be executed by its name and told to load a file from memory, and a process that runs can map one as code. Neither is an execution of that file.
* Bad, because the names are counted once. A file that is removed after the program started is not reported. The kernel tells whoever asked that the execution has begun a little before it ends, so a file that is removed at that instant is reported or not: in 20 tries on each kernel, run twice, it was reported between 4 and 20 times.
* Bad, because a program made as long as the program of root that asks for it is `low` and not `high`.
* Bad, because runc without root, and whatever else runs a copy of itself from memory, is a `low` alert on every container until an exception is written.
* Bad, because a process that was created before the sensor started, or whose creation was lost, has no known asker. Its alert cannot be lowered or silenced.
* Bad, because a process that already ran from such a file when the sensor started is not reported.

### Confirmation

* `TestAProgramWithNoNameIsFoundWhenItIsExecuted`, `TestACopyOfTheProgramThatAskedIsLow`, `TestAProgramThatRunsItselfAgainAfterItsFileWasRemovedRaisesNothing`, `TestWhatRunsFromMemoryWithoutBeingExecutedRaisesNothing`, `TestAProgramInADirectoryOfEverybodyRaisesNothing`, `TestAFileRemovedWhileItIsBeingExecutedIsSeenWithANameOrAsRemoved`, `TestAnExceptionForAProgramWithNoNameNamesTheProgramThatAsked` and `TestAProgramWithNoNameOnAConnectionIsOneIncident`, on every kernel of the matrix.
* `memfd-implant`, `python-memfd` and `python-unlinked-shell` in the attack corpus, and `build-and-run-test`, `reexec-after-upgrade` and `self-copy-in-memory` in the benign suite.
* runc 1.6.1 was run in a virtual machine with kernel 6.12. As root it executes `runc init` from a read-only mount of its own, a file with a name, and nothing is raised. Without root it executes it from a file of `memfd_create` that has the size of `runc`, which is the `low` alert.
* Read in their source and not run: runc 1.1.12 and crun try the read-only mount, then the file in memory, then one of `O_TMPFILE`, then one that is removed. runc checks that it runs from a copy by asking whether the count of names is zero, which is the fact that this rule reads. systemd keeps its executor open by a descriptor and starts services through it, so after an upgrade and until it is told to run itself again, they run a file that was removed.

## Pros and Cons of the Options

### An execution from a temporary directory

* Good, because it is what most droppers do.
* Bad, because it is a list of places, and the next directory is not in it.
* Bad, because compilers, test runners and installers do the same, all day.
* Bad, because the file is there to be looked at, which is what a defender wants.

### Watch `memfd_create`

* Good, because it says who made the file, and when.
* Bad, because it is a system call, and ADR 0002 set those aside: browsers, graphics and sound make such files all the time and execute none.
* Bad, because it does not see a file that was removed, and one more hook is two more programs.

### An execution of a file with no name

* Good, because it is the step that cannot be left out, read from the state the kernel keeps.
* Bad, because of what is not an execution, listed above.

### The place, inside an incident

* Good, because an incident already says that something is wrong, and the place then adds to it.
* Bad, because nothing here says yet how often it would add to the wrong one.
