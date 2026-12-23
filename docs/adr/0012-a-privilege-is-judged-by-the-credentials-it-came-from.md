---
status: accepted
date: 2026-12-23
---

# A privilege is judged by the credentials it came from, not by the program that has it

## Context and Problem Statement

A local exploit of the kernel ends, more often than not, in one line: the process gets the credentials of root. From then on it is a root process like any other. Processes become root all day for good reasons too: `sudo`, `su`, `passwd`, a daemon that gave up root and takes it back, a login.

How does the sensor tell one from the other, without a list of the programs that may?

## Decision Drivers

* No list of programs. A list has to be kept for each distribution, and an exploit that works through a program on the list is hidden by it ([ADR 0002](0002-invariants-not-sequences.md)).
* What is compared must be read in the kernel at the instant of the change, where the process cannot alter it.
* What is legitimate is decided in user space, and a recording must carry enough to decide it again ([ADR 0003](0003-kernel-user-boundary.md)).
* The same object must load from 5.15 on ([ADR 0001](0001-supported-kernels.md)).

## Considered Options

1. A list of the programs that may become root
2. Watch the system calls that change ids, and alert on a root process that made none
3. Compare the old and the new credentials where the kernel installs them, and ask whether its own rules allowed the change

## Decision Outcome

Chosen option: "Compare the old and the new credentials where the kernel installs them, and ask whether its own rules allowed the change".

**Where.** `commit_creds` is the function through which the kernel changes the credentials of a task: the calls of the `set*id` family, `capset`, `unshare` and `setns` with a user namespace, and the execution of a program. It is also the function most exploits call, since it is there to be called. A tracing program runs at its entry, when the old credentials are still in place and the new ones are complete, and reads both.

**What is sent.** Most changes give something up, and the kernel program drops them. A record is sent when one of the four user ids becomes 0, when a capability is held that the old credentials were not permitted, or when the new user namespace is less deep than the old one. The record has both sets whole: ids, capabilities, the depth of the user namespace, and whether user 0 of the machine has an id in it.

**The program of an execution.** An execution settles which file its privileges come from before it installs them. A second tracing program runs at that point, at the entry of `security_bprm_creds_from_file`, and notes down in the storage of the task which file it is, its mode, the user the kernel is going to run it as, and the address of the credentials being prepared. `commit_creds` then belongs to the execution only if those are the credentials it is given, and the record carries the note. [ADR 0013](0013-credentials-are-compared-with-the-last-ones-installed.md) adds one more program at the start of the execution, for when the kernel skips this one.

The image of the process is not enough for this. A format registered with `binfmt_misc` can run with the privileges of the file while the image is the interpreter: `sudo` of another architecture under an emulator is that. Nor is the owner on disk, since a mount can map ids. And being inside `execve` is not enough either, because an exploit can run there, and what it installs is not what the execution prepared.

**What is legitimate.** The rule is called `unearned-privilege`, or P1. A user id may become 0 only if one of these holds:

* the old credentials had `CAP_SETUID` effective, in a user namespace where user 0 of the machine has an id;
* the old real, effective or saved user id was 0 already;
* they are the credentials that an execution prepared, for a program with the set-user-ID bit that the kernel runs as root, and the real user id stays what it was.

A capability that was not permitted before may appear only in the credentials that an execution prepared. And a user namespace is left only for a deeper one. These are the rules the kernel applies in `setresuid`, `capset`, `execve` and `setns`; the sensor applies them again to the result. Anything else is `critical`: there is no lesser version of it.

**The user namespace.** An ordinary user can create a user namespace and hold every capability in it, and many exploits start there, because it opens more of the kernel to them. The `CAP_SETUID` they hold there says nothing about the root of the machine. That is why the map of the namespace is read, and why capabilities of a namespace other than the initial one are never counted as gained.

### Consequences

* Good, because `sudo`, `su`, `pkexec`, a login and a program nobody has heard of pass by construction. No exception is needed for any of them.
* Good, because an exploit does not hide behind the program it runs in. Its name, its path and the package it came from are not looked at.
* Good, because it does not matter which bug was used, nor whether anyone knows it.
* Good, because the hook is quiet: it runs only when credentials change, and sends only when they grow.
* Bad, because credentials that are written in place never go through `commit_creds`. An exploit that can write to kernel memory and sets the ids of its own credentials to zero changes them without this rule seeing it. That is another detection, the one of [ADR 0013](0013-credentials-are-compared-with-the-last-ones-installed.md).
* Bad, because an exploit that gets root to run a program for it has no change to judge: overwriting `modprobe_path`, or the page cache of a set-user-ID program. Everything there is a legitimate transition.
* Bad, because during an execution a capability is accepted without asking what gave it. The capabilities of the file are not read.
* Bad, because each execution now costs a second program and a note of 40 bytes that lasts as long as the task. When there is no memory for the note, the execution is taken as legitimate, and the record says that its program is unknown.
* Bad, because only user ids and capabilities are judged. A group id that becomes 0 is in the record and raises nothing.
* Bad, because an attacker with code in the kernel can also detach the program or change what it reads. The record is sent before the change takes effect, which leaves the attacker the time before it and not the time after.

### Confirmation

* `internal/adapters/ebpfsource/creds_kernel_test.go` runs on every kernel of the matrix. It takes each legitimate way for real: the execution of a set-user-ID program, of one with capabilities, of one that an interpreter runs and of one on a mount that maps ids, root taken back from the saved id, root taken with `CAP_SETUID`, a user namespace with and without the root of the machine. It checks what is reported about each, and that none raises an alert.
* `internal/app/detect/unearned_test.go` checks the rule against each way that is not legitimate, from hand-made events.
* A transition that the kernel does not allow cannot be made from user space without a bug. The lab will make it with a kernel module of its own, inside the virtual machines only.

## Pros and Cons of the Options

### A list of the programs that may become root

* Good, because it is simple to explain.
* Bad, because it is never complete, and each gap is a false alert.
* Bad, because an exploit run from a program on the list, or one that takes its name, is covered by it.

### Watch the system calls that change ids

* Good, because it needs nothing but tracepoints.
* Bad, because the system call is not where the decision is made, and there are several, in two sizes, besides the execution of a program.
* Bad, because the absence of an event is what would raise the alert, so every lost record would be one.

### Compare the credentials where the kernel installs them

* Good, because one hook sees every way that goes through the kernel's own function, whoever called it.
* Good, because the evidence is in the record: both sets, at one instant.
* Bad, because it depends on a function that is not a stable interface. It is the same one, with the same argument, in every kernel of the matrix.
* Bad, because it says nothing of credentials changed any other way.
