---
status: accepted
date: 2026-12-23
---

# Every hook of the life of a process is attached twice, and checked

## Context and Problem Statement

The kernel does not run a tracing program on a CPU where that same program is already running. It is there to stop a program from calling itself. But a program can be preempted halfway, and one that was preempted still counts as running. Until its task gets the CPU back, every other task on that CPU goes through the hook and nothing runs.

The stress test of [ADR 0013](0013-credentials-are-compared-with-the-last-ones-installed.md) showed that this is not rare on a kernel that preempts tasks inside the kernel. Processes were created, executed programs and ended with no record of it, and the sensor did not know: the counter of lost records was only for a full ring.

How does the sensor stop missing those events, and how does it know when it does?

## Decision Drivers

* A sensor has to know when it is blind, and say it.
* An attacker can choose the moment. Keeping the CPUs busy and creating processes takes no privilege.
* An event reported twice is also an error: a reader of the records counts it.
* The same object must load from 5.15 on ([ADR 0001](0001-supported-kernels.md)).

## Considered Options

1. Read from the kernel how many times each program was skipped, and report it
2. Do not let the program be preempted, with `bpf_preempt_disable`
3. Do not wake up the reader of the ring from inside the program
4. Attach each program twice, and check at the end that one of them ran

## Decision Outcome

Chosen option: "Attach each program twice, and check at the end that one of them ran".

**Two copies.** The kernel counts for each program apart. The same code is loaded as two programs and both are attached to the hook, so while one is stopped the other does the work. This is done for the creation and the end of a process, the execution of a program, and `commit_creds`.

**Once each.** The first copy that runs takes the event: it puts its name in a table, in one operation that fails if the name is there. The second one finds it and leaves. The name is the process and, for an execution, its number, which the kernel keeps. For `commit_creds` it is the pair of credentials, the old and the new, in the note of the task.

**The check.** A third program is attached after the two. It only looks for the name in the table, and if it is not there it counts the event as lost, with the ones that did not fit in the ring. The kernel runs the programs of a tracepoint in the order they were attached. `commit_creds` has no check: a change that was missed is noticed later, as credentials that nobody installed.

**The end of a process.** The tracepoint fires for each thread, and the end of the process is the one of its last thread. When several end at the same time, more than one can find that nobody is left, and the end was reported more than once. The table settles that too.

### What was measured

Twenty runs of `TestManyProcessesAtOnceAreReportedOnceEach` on each side: 16 processes at a time on two CPUs, 32,000 processes and 24,000 changes of credentials in all.

| | 7.3, lazy preemption: before | after | 6.18, full preemption: before | after |
| --- | --- | --- | --- | --- |
| Created and not reported | 187 | 17 | 0 | 0 |
| Executions not reported | 8 | 0 | 0 | 0 |
| Ended and not reported | 34 | 0 | 0 | 0 |
| Ended and reported more than once | 107 | 0 | 52 | 0 |
| Changes of credentials not reported | 102 | 0 | 131 | 1 |
| Processes missed and not counted as lost | all | 0 | – | – |

The numbers change from one run to the next: on 7.3, the processes created and not reported were 187 and 276 in two measurements of the code from before, and between 6 and 17 in 32,000 with two copies. Kernels that do not preempt inside the kernel, as the rest of the matrix is configured, skipped nothing.

### Consequences

* Good, because an event is missed only if both copies are stopped on the same CPU.
* Good, because what is still missed is counted, and appears in the output and in the recording as any other loss.
* Good, because each event is reported once.
* Bad, because it is less often, not never. On 7.3 one process in some two thousand was still created unseen under this load.
* Bad, because each of these hooks runs three programs. The second and the third do little, one look at a table each. The cost is to be measured with the rest.
* Bad, because the hooks of the control groups and the two that note down what an execution prepares have one copy and no check. The latter two cover each other. A control group that was created unseen has no path in the alerts.
* Bad, because the check can be skipped as well. It is a few instructions long, so that is far less likely.

### Confirmation

* `TestManyProcessesAtOnceAreReportedOnceEach` fails if a process goes unseen and is not counted, or if one is reported twice.
* `TestAnEventIsReportedOnceByWhicheverCopyOfItsHookRuns` detaches one copy, the other, both and none. With both detached the event must be counted as lost.

Both run on every kernel of the matrix.

## Pros and Cons of the Options

### Read how many times each program was skipped

* Good, because the kernel keeps the count already.
* Bad, because it says how much was missed and nothing is done about it. It is also the count of each program, and with two copies that is not the count of events.

### Do not let the program be preempted

* Good, because on paper it removes the cause.
* Bad, because it was tried and made it worse: in the same test, 1072 creations of a process were skipped where there had been 112. The kernel switches to the waiting task at the very moment the program allows it again, and the program is still running.
* Bad, because it exists only since 6.10.

### Do not wake up the reader

* Good, because the reader would not take the CPU from the program that woke it.
* Bad, because it was tried and the difference was small: 167 creations unseen instead of 276, and as many executions. It is not the cause.
* Bad, because the reader would find the records later.

### Two copies and a check

* Good, because it works on every supported kernel.
* Bad, because it is more programs to load, and a table that each event writes to.
