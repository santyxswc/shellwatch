---
status: accepted
date: 2026-12-26
---

# A shell on a connection can be refused before it runs

## Context and Problem Statement

The sensor reports. By the time it says that a shell is being driven over the network, the shell is running ([ADR 0003](0003-kernel-user-boundary.md)). [ADR 0002](0002-invariants-not-sequences.md) kept the BPF security module for a mode that stops something, and left it for later.

Of the seven detections, one describes a state that can be read in full in the kernel at the instant a program is asked for: the first, when it is critical ([ADR 0007](0007-direct-shell-is-a-state-of-the-standard-descriptors.md)). The standard input of the process and its standard output or error are a connection, and the program is a shell.

Can the sensor refuse that execution, without refusing anything that it would not have called critical?

## Decision Drivers

* A sensor that stops a program by mistake breaks the machine it watches. One that only reports a mistake does not.
* The engine in user space knows the lineage, the control group and the exceptions. The kernel side has to decide alone, in the path of every execution.
* Nothing may change for whoever does not ask for it: the same alerts for the same recording.
* A kernel that cannot refuse must say so, not pretend.
* The sensor gives up its privileges once it watches ([ADR 0019](0019-the-sensor-gives-up-its-privileges-once-it-watches.md)).

## Considered Options

1. Kill the process from user space when the alert is raised
2. Refuse in the kernel, with a program of the BPF security module on `bprm_creds_for_exec`
3. Refuse in the kernel, with a program of the BPF security module on `bprm_check_security`

## Decision Outcome

Chosen option: "Refuse in the kernel, with a program of the BPF security module on `bprm_check_security`". It is off unless `shellwatch run -block` asks for it.

### What is refused

The hook runs when a task asks for the execution of a file, before anything of the task has changed. The answer is `EPERM`, and the task goes on running what it ran. It is refused when all of this is true:

1. The task is not a kernel thread.
2. Its descriptor 0, and its descriptor 1 or 2, are what the first detection counts as a connection: a socket of an internet family that does not listen, and that is not a datagram socket on a loopback address with no remote end. The descriptors are read in the kernel by the same code that fills the events.
3. No exception for the first detection names the file.
4. One of these:
   * **The file is named like a shell or a script interpreter.** The detection would call this execution critical.
   * **The task runs a shell that no exception names, and it was created with the connection already on its descriptors.** The detection called its creation critical. This is the shell that was given the connection after it started, as with `exec 0<>/dev/tcp/…`: it runs every command in a copy of itself, and what is left to refuse is the program that each copy asks for.

The name is the one the file has in its directory, with a version at the end left out, as in `python3.14`. The list of names is the one of the engine. User space writes it into a map before the hook is attached, so there is one list.

A task "created with the connection" is noted down by two more programs on the creation of a task, loaded only with `-block`. The note lives with the task.

The second case was first written as "the program that asks is a shell", with no word about how the task was created. That refuses more than the detection calls critical. A script that runs `program <&3 >&3` on a connection creates the copy of the shell first and moves the descriptors afterwards: the detection sees a program that is not a shell, calls it high, and a health check written that way would have been stopped. The same goes for a shell that takes a connection and then becomes another program with `exec program`. Both are let through, and `TestAShellThatPutsAProgramOnAConnectionIsNotRefused` measures it.

### Why this hook

The kernel calls `bprm_creds_for_exec` once for an execution, with the file that was asked for. For a script that file is the script. It calls `bprm_check_security` once for every file it has to open to carry the execution out: the script, and then the program named in its first line. So the interpreter is seen as the file it is, by the same code as any other program, and a shell script started on a connection is refused when the kernel reaches the shell (`TestAShellStartedOnAConnectionIsRefused/a_script_that_the_shell_reads`).

Both hooks run before the point where an execution can no longer fail, so the caller gets the error and nothing is killed.

### What the kernel side cannot tell, and lets through

Whenever it cannot be sure that the engine would call it critical and that no exception covers it, the execution runs. The engine still sees it and raises what it always raised.

* **Where an exception applies.** An exception is a program and a place: what it descends from, or its control group. The lineage of the engine is built from the events and does not follow the process that adopts an orphan, and a control group is matched by a pattern. Neither is reproduced in the kernel. So a file that an exception for the first detection names is let through everywhere, and so is what a shell named by an exception runs. Where the exception does not cover it, the alert is raised as before. An exception that names a shell therefore turns the refusal off for that shell on the whole machine, and the sensor warns about it when it starts.
* **BusyBox.** One file that is many programs. Which one it is this time is in its arguments, which are not there to read at the hook. The name `busybox` is left out of the map.
* **A link named like a shell to a file that is not.** The engine reads the path as well as the name of the file. The kernel side reads the name of the file.
* **A shell that was already running on the connection**, and the copies a shell makes of itself. There is no execution to refuse. The program that such a copy asks for is refused.

In each of these the engine may say critical for something that ran. The reverse does not happen: the tests below hold the kernel side to what the engine says.

### A refusal is an event

The kernel side reports each refusal: the process that asked, its descriptors as they were when the decision was made, the file, and which of the two cases it was. It is a new kind of event, `refused`, and the recording format becomes version 7.

The engine raises the alert of the first detection from it, with one more reason, "the execution was refused". It does not ask the exceptions: the kernel side already let through every program they name, and what was done is always told. The severity is not forced either. The engine checks its rule on what the kernel side read, so if the two ever disagreed it would show.

Following [ADR 0008](0008-one-alert-per-incident.md):

* A refusal that opens an incident is the alert that opens it.
* The first refusal in an incident that was already open is an alert with the change `refused`.
* Later refusals of the incident are counted in it.
* A shell that was given a connection runs each command in a copy of itself, and for the engine each copy is an incident, with or without this mode. That they are refused is told for the first copy and counted for the others of the same shell.

For other tools the alert has `event.type` set to `denied`, the value that the Elastic Common Schema gives to what a control stopped, `event.action` set to `incident-refused` for the new change, the file in `file.*`, and `shellwatch.refused` ([ADR 0018](0018-alerts-for-other-tools-use-the-elastic-common-schema.md)). `event.outcome` is left alone: it is about whether the action that the event describes succeeded, and the alert describes a detection.

**In OCSF.** [ADR 0024](0024-alerts-are-also-written-as-detection-findings-of-ocsf.md) left out the profile of the schema for security controls, because the sensor only watched. With `-block` it does something, and that profile is what the schema has to say so. Its description is that it "describes the action and disposition reported by a security control for the activity or finding represented by an event", and Detection Finding is one of the classes that take it. So a finding about a refused execution has `action_id` 2, `Denied` ("the attempted activity was denied"), and `disposition_id` 2, `Blocked` ("denied access or blocked the action to the protected resource"), and names `security_control` among its profiles. The other choice was to leave it under `unmapped`, where no tool looks for it: a place that takes OCSF can ask for everything that any control blocked, and the refusals would be missing from the answer.

Only those findings use the profile. Every other finding is written as before, byte for byte, with or without `-block`. The schema has a value for a control that only looked, `Observed`, but writing it would change every line for whoever does not refuse anything, and would say nothing that the class does not say already.

The two attributes are about the alert and not about the incident. A finding is created and then updated, and a later update of the same finding, such as one that says that the incident got worse, does not carry them. Whoever keeps only the last state of a finding has the count in `unmapped.incident.refusals`. The rest follows the other format: the change `refused` is an update, said in `unmapped.incident.change`; the file that was refused is the file of the first evidence; what the process asked for and why it was refused are in `unmapped.refused`.

### A kernel that skips the hook

[ADR 0014](0014-every-hook-is-attached-twice-and-checked.md) found that the kernel does not run a tracing program on a CPU where the same program is already running. For a program that refuses, not running means letting through. So the question was asked again for this kind of program, on each kernel of the matrix, by reading the sources of the stable branches:

| Kernel | What the trampoline does for a program of the security module |
| --- | --- |
| 5.15 | `__bpf_prog_enter` in `kernel/bpf/trampoline.c` is the same for every program on a trampoline. It adds one to `prog->active`, and if the result is not one it counts a miss and returns 0, which skips the program. **Skipped like the others** |
| 6.1 (stable), 6.6, 6.12, 6.18, 7.3 | `bpf_trampoline_enter` asks `bpf_prog_check_recur`, in `include/linux/bpf_verifier.h`, which answers no for `BPF_PROG_TYPE_LSM`. The entry without the counter is used. **Never skipped** |

The first release of 6.1 did not have that function. The stable branch does, and the kernels of the matrix are built from the stable branches.

On 5.15 a skip needs the program to be interrupted on a CPU by something that executes a program on the same CPU. The kernel of the matrix is built without full preemption and has no switch for it, so it could not be provoked there. `TestTheKernelDoesNotSkipTheProgramsThatRefuse` refuses 800 executions from 16 processes at once and logs the misses that the kernel counts; they were zero on the six kernels. The sources say it can happen, so it is treated as something that does.

The hook is attached twice on every kernel, as the others are. When the first copy refuses, the kernel does not run the second, so one refusal is one event. There is no third program that checks the two, as ADR 0014 has: an execution that both copies miss goes on, the tracing programs report it, and the engine raises the alert without the refusal. That alert is the check. The misses of each copy are in the metrics, with the other programs.

The two programs that note down a task are tracing programs, and those can be skipped on every kernel. They are two for the same reason. A task that both miss is not noted down, and what it asks for is let through.

### A kernel that cannot

`-block` needs the kernel built with `CONFIG_BPF_LSM` and `bpf` in the list of active security modules, which is the `lsm=` parameter or `CONFIG_LSM`. The sensor reads `/sys/kernel/security/lsm` before it loads anything. Without `bpf` there, or if the kernel refuses the programs or their attachment, it ends with an error that says which, and watches nothing. It never goes on without refusing. `shellwatch doctor` has a line for it, which is a warning and not a failure.

Without `-block` the four programs are not loaded, so the sensor starts on a kernel without the module as before.

### Privileges

The programs are loaded and attached while the sensor still has `CAP_BPF` and `CAP_PERFMON`. What keeps them attached is a file descriptor, and that needs no capability. `TestASourceGoesOnWithoutItsPrivileges/with-block` gives the capabilities up and then has a shell refused.

### Consequences

* Good, because the most common reverse shells never run: `bash -i >& /dev/tcp/…`, `nc -e /bin/sh`, a `dup2` of the socket and an `execve` of a shell.
* Good, because the rule is the one of the detection, read from the same descriptors by the same code, and the list of names is one.
* Good, because nothing is killed. The process that asked gets an error, as it would for a file it may not execute.
* Good, because whoever does not ask for it gets the sensor of before: no program more, the same alerts.
* Neutral, because a refusal is still an alert to look at. The process that asked is still there, and it is the intruder.
* Bad, because it stops the shell and not the attacker. A shell that already has the connection keeps its built-in commands. A program that reads commands from a socket of its own was never a shell. The relayed shell of the second detection is found only by asking who holds the other end, which takes time, and is not refused. [evasion.md](../evasion.md#refusing-the-shell) has the list.
* Bad, because an exception for a shell is all or nothing for the refusal.
* Bad, because the descriptors are read when the kernel asks. A task that shares its table of files with another could have them changed between the question and the execution. It was not measured. The execution is then reported as any other, with its alert.
* Bad, because it ends with the sensor. Between the end of the sensor and its restart by systemd, two seconds later, nothing is refused. Whoever is root can detach it.
* Bad, because not every distribution has `bpf` in its list of security modules by default, and Ubuntu does not ([ADR 0002](0002-invariants-not-sequences.md)). There it takes a kernel parameter and a reboot.

### Confirmation

`internal/adapters/ebpfsource/block_kernel_test.go` on the six kernels of the matrix, all of which have the module: a shell and a script on a connection are refused; what a shell on a connection runs is refused; the same without `-block` runs; nine states that the kernel side has to let through run, with the alert they had; a program named by an exception runs, where the exception expects it and elsewhere; either copy of each hook is enough; a refusal becomes one alert. `TestAKernelThatCannotRefuseSaysSo` holds the error. `refused_test.go` in `internal/app/detect` holds what the engine does with a refusal.

For OCSF, the pinned copy of the JSON Schema of Detection Finding was fetched again with the three profiles. It differs from the one of ADR 0024 only in the nine attributes that the profile adds to the class. The tests check against it a finding of a refusal that opens an incident and one in an incident that was open, and one of them is kept as a reviewed document. They also check that a document has these attributes exactly when it names the profile. Unlike the documents of ADR 0024, the new one was not sent to the validator of the server of the schema.

## Pros and Cons of the Options

### Kill the process from user space when the alert is raised

* Good, because the engine knows everything: lineage, control group, exceptions.
* Good, because it needs no security module.
* Bad, because the shell has run by then. Milliseconds are enough for a command.
* Bad, because it kills. A mistake ends a process that was doing something.
* Bad, because the sensor would have to keep the capability to kill, against ADR 0019.

### Refuse on `bprm_creds_for_exec`

* Good, because it runs once for an execution.
* Bad, because for a script it sees the script, and the interpreter would have to be read from the file.
