---
status: accepted
date: 2026-12-23
---

# The code that runs with given privileges must be of root

## Context and Problem Statement

A set-user-ID program of root lets any user run its code as root. A bug in one is the way to root that needs nothing from the kernel. Two that were in nearly every distribution, CVE-2021-4034 in `pkexec` and CVE-2023-4911 in the dynamic loader, end the same way: the program loads a library that the user wrote.

The detections of [ADR 0012](0012-a-privilege-is-judged-by-the-credentials-it-came-from.md) and [ADR 0013](0013-credentials-are-compared-with-the-last-ones-installed.md) say nothing about it. The program got its privileges by the rules, and nobody touched its credentials afterwards.

What tells such a process from one that is doing its work?

## Decision Drivers

* The bug is different every time. What is checked must not depend on which one it was.
* No list of programs, libraries or directories ([ADR 0002](0002-invariants-not-sequences.md)). They differ between distributions, and a list is something to get around.
* `sudo` and `su` run programs of users all day, and must stay quiet.
* The hook is one of the busiest of those in use: every library that any process loads goes through it.

## Considered Options

1. Look for known signs of each bug: odd variables of the environment, or an empty list of arguments
2. Keep a list of the directories a set-user-ID program may load code from
3. Check who controls each file that a process with given privileges runs code from

## Decision Outcome

Chosen option: "Check who controls each file that a process with given privileges runs code from".

A set-user-ID program is safe to offer to everybody only while nobody but root decides what its code is. The program is of root, and so are the dynamic loader and every library it asks for. A file of somebody else among them means that somebody else decided.

**Which processes.** Those that were given privileges by the execution of a program and still have them. The sensor notes it down for the task when the credentials that an execution prepared are installed and give something ([ADR 0012](0012-a-privilege-is-judged-by-the-credentials-it-came-from.md) says what counts), with the program that gave it. The note goes to the processes it creates. It ends with the execution of another program, if the real user is root by then or if no privilege is left.

That end is what keeps `sudo` quiet. `sudo` makes root the real user, or the user it was asked for, before it executes the command. From there on it is root who runs programs, and root may run anything. Up to there, everything `sudo` itself loads is checked.

**Which files.** Every one that is mapped with the right to execute, seen at `security_mmap_file`: the program, the loader and each library. And every one whose execution is asked for, seen at `security_bprm_creds_for_exec`. The second hook is for scripts. The kernel does not map a script, it maps the interpreter.

An execution counts only if it hands the privileges on. The effective user id goes on to the new program, and so do the ambient capabilities. The other capabilities do not, nor does a saved user id. A program with `cap_net_bind_service` that runs a script of its user gives nothing to it, and that is an ordinary thing to do.

**What is reported.** A regular file that is not of root, or that every user or a group other than that of root can write. The kernel side leaves out the file that gave the privileges, because root gave them to that very file. It sends one record for each process and file, with the path. User space decides, as in [ADR 0003](0003-kernel-user-boundary.md): the rule also trusts the owner of the program that gave the privileges. That matters for a program that is not of root and that root gave capabilities to. Whoever owns it decides about its code already.

**Code written while running.** Some programs write machine code, put it in a file with no name and map it from there. That file has the owner of any other that the process creates, and it is left out for that. For a process that is root it is a file of root. If a user made it and handed it over, its owner is the user, and it is reported.

**The rule.** It is called `foreign-code`, or P3, and is always critical.

### Consequences

* Good, because it does not depend on the bug, and there is nothing in it to keep up to date.
* Good, because the record is made before any of the code runs. The process that loads the library cannot do anything about it.
* Good, because the alert names the file. It is the first thing that whoever answers it wants.
* Bad, because code that is not in a file of its own is not seen: machine code injected through a buffer overflow, or a page made executable with `mprotect` after it was filled.
* Bad, because a script that an interpreter opens by itself is data to the kernel. `sh script` runs a program of root that reads a file.
* Bad, because a program with capabilities acts as its user, so a file with no name that the user hands to it cannot be told from one of its own.
* Bad, because the permissions of an access control list are not read. A file of root that such a list lets a user write looks like any other one of root.
* Bad, because the owner is the one on disk. On a mount that maps ids it can be another one than the kernel goes by, and the library of a program there may be reported without a reason.
* Bad, because a file system decides who owns its files. One that a user serves through FUSE can say root. The kernel lets other users into such a mount only if root allowed it in `/etc/fuse.conf`.
* Bad, because privileges inside a user namespace are not looked at, as in ADR 0012. A set-user-ID program inside a rootless container is not covered.
* Neutral, because a process that was already running when the sensor starts is taken to have given privileges if it runs a set-user-ID program of root and its real user is another one. Which program gave them to its children is not known.

`security_mmap_file` has two copies and no check, for the reasons of [ADR 0014](0014-every-hook-is-attached-twice-and-checked.md). There is nothing to compare with that would tell that both were skipped. The hook at the start of an execution has one copy: a program that it misses is seen when it is mapped, and only a script is lost.

### Confirmation

* `TestCodeThatIsNotOfRootInAPrivilegedProcessIsACriticalFinding` has a set-user-ID program and one with a capability use files of several owners, before and after they give up their privileges.
* `TestTheSetUserIDProgramsOfTheSystemRunNoForeignCode` runs the set-user-ID programs of the system as an ordinary user, and nothing may be reported.
* The [escalations](../escalations.md) that go through the set-user-ID program of the lab.

All of them run on every kernel of the matrix.

## Pros and Cons of the Options

### Look for known signs of each bug

* Good, because it can say which bug it was.
* Bad, because it finds only what is known already, and each sign can be avoided by an exploit that knows about it.

### Keep a list of directories

* Good, because it is a comparison of text.
* Bad, because `/usr/lib` is not where every distribution keeps its libraries, and a path says nothing about who can write the file.

### Check who controls the file

* Good, because it is the property that makes a set-user-ID program safe, checked where it is broken.
* Bad, because of what is not in a file, listed above.
