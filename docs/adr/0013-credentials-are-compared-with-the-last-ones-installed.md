---
status: accepted
date: 2026-12-23
---

# Credentials are compared with the last ones that were installed

## Context and Problem Statement

[ADR 0012](0012-a-privilege-is-judged-by-the-credentials-it-came-from.md) judges the credentials that the kernel installs, in the function where it installs them. An exploit that can write to kernel memory does not need that function. It sets the ids of its own credentials to zero where they are, or has its task point to the credentials of somebody else. The process is root and no function was called that could be watched.

How does the sensor notice a change that nobody made?

## Decision Drivers

* There is no event to hook. A write to memory is only visible in what it leaves behind ([ADR 0002](0002-invariants-not-sequences.md)).
* The cost has to stay where processes are created and end, not on every operation of the machine.
* A sensor that misses a legitimate change must not turn it into an alert about an attack.
* The same object must load from 5.15 on ([ADR 0001](0001-supported-kernels.md)).

## Considered Options

1. Read the credentials of every process from time to time and compare them with those of its parent
2. Check, on each privileged operation, that the credentials are the expected ones
3. Remember, for each task, the last credentials that were installed on it, and compare at the points the sensor already watches

## Decision Outcome

Chosen option: "Remember, for each task, the last credentials that were installed on it, and compare at the points the sensor already watches".

**The invariant.** The kernel never changes credentials that are in use. Threads share them and read them without a lock, so a change is always a new object, prepared apart and then installed by `commit_creds`. What a task has is therefore what was last installed on it, or what it was created with.

**The note.** Each task gets a note in BPF task storage: the ids, the five sets of capabilities, the user namespace, and the address of the object they are in. The kernel frees it with the task. It is written when a task is created, when `commit_creds` installs new credentials, and, for what was already running, when the sensor starts.

**The comparison.** It is made when a task creates another, when an execution begins, when the task ends, and at the entry of `commit_creds`, where the old credentials must be the ones in the note. After a difference is reported the note takes the new value, so it is reported once.

**The two pointers.** A task has a pointer to who it is for the others and another to who it acts as. The kernel makes them differ for a moment when it acts for somebody else, and in that state it creates threads but never a process. When a process is created or ends, the one it acts with is compared. An exploit that changes only that one leaves a process that `ps` and `/proc` show as an ordinary user, and it is found.

**The rule.** It is called `tampered-credentials`, or P2, and there are two cases:

* *The same object with other contents.* There is no other explanation than a write to kernel memory, so it is `critical` whatever the new contents are, also when they give nothing.
* *Another object.* There is one: the installation was not seen. The kernel program sends it only if it gives something, and the change is then judged by the rules of P1, as if it had been installed.

**A hook can be skipped.** The kernel does not run a tracing program on a CPU where the same one is already running, and one that was preempted halfway counts as running. A legitimate change that is missed that way looks like one that nobody made. What explains it has to be exact, so the note also has the address of the credentials that the last execution prepared, and the program they were for. If the object that is found is that one, it is the execution that was missed, and P1 judges it with that program. The image of the process would not do: the set-user-ID bit of a program gives nothing on a mount with `nosuid`, and would excuse an exploit that runs in one.

The same can happen to the hook that notes down the program, which ADR 0012 has at `security_bprm_creds_from_file`. A set-user-ID program executed by a process that had executed another one before would then raise an alert by P1. So the address is noted down once more, earlier, at `security_bprm_creds_for_exec`: both have to be skipped in one execution for that to happen.

### Consequences

* Good, because an exploit is found by what it leaves, whatever it used to write there.
* Good, because in the lab the four ways of doing it raise an alert on every kernel of the matrix: written over, written over by a process that starts nothing afterwards, both pointers replaced, and only the one that counts.
* Good, because the two rules close each other's gap. Overwriting the credentials to have `CAP_SETUID` and then calling `setresuid`, which P1 would accept, is found at the entry of the function at the latest.
* Bad, because it is found late. A process that writes over its credentials and lives for hours without creating a process, executing a program or changing its credentials is reported when it ends. Whatever it did as root meanwhile was not announced.
* Bad, because what a task had when the sensor started is trusted.
* Bad, because the note is in kernel memory too. An exploit that can write anywhere can write there, or detach the programs, if it knows about the sensor.
* Bad, because a hook that is skipped at the end of a process is a comparison that is not made. On the kernel of the matrix that preempts the most, 7.3, with 16 processes at a time on two CPUs, that happened to at most 27 of the ends of some thousands of processes in one run. On the other five it did not happen.
* Bad, because every creation and end of a task now reads its credentials, each execution runs a third program, and each task takes a note of 144 bytes. The cost of the hooks is to be measured with the rest.
* Bad, because the group ids and the security modules are left out of what makes another object suspicious.

### Confirmation

* The [escalations](../escalations.md) run four ways of changing credentials with nobody told, with a kernel module, on every kernel of the matrix.
* `TestManyChangesAtOnceAreNotTakenForTampering` has 16 processes at a time make 1200 legitimate changes, on every kernel of the matrix, and checks that none raises an alert. On 7.3 the kernel skips some of the hooks while it runs, and some changes are found late.
* `TestAHookThatIsSkippedRaisesNothingAboutASetUserIDProgram` detaches each of the three hooks in turn between two executions of a process. `TestAMissedInstallationIsJudgedByWhatTheExecutionPrepared` rewrites the note of a live process, and checks that the same credentials are excused when the execution prepared them and are not when it did not.
* `internal/app/detect/tampered_test.go` checks the rule from hand-made events.
* The [benign suite](../benign.md) and the attack corpus run next to it and raise nothing by this rule.

## Pros and Cons of the Options

### Read every process from time to time

* Good, because it needs no hook.
* Bad, because a process that differs from its parent is ordinary: that is what `sudo` leaves. Without knowing what was installed there is nothing to compare with.
* Bad, because a short process is never read.

### Check on each privileged operation

* Good, because it would be found at the first use, before it does harm.
* Bad, because the functions that check for a privilege run many thousands of times a second. It costs the most on the machines that work the most.

### Remember what was installed

* Good, because the comparison is exact, and cheap at the points where it is made.
* Good, because the kernel keeps and frees the note with the task.
* Bad, because of the time between the write and the next of those points.
