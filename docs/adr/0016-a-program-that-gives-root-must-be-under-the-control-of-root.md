---
status: accepted
date: 2026-12-23
---

# A program that gives root away must be under the control of root

## Context and Problem Statement

The kernel lets a process become root by the execution of a set-user-ID program of root, and [ADR 0012](0012-a-privilege-is-judged-by-the-credentials-it-came-from.md) takes that as a legitimate way. It does not ask where the program came from.

There are two ways to have one that should not exist. An intruder that was root once leaves a copy of a shell with the set-user-ID bit, to be root again whenever it wants. And some bugs of the kernel make such a file for an ordinary user: with CVE-2021-3493 and CVE-2023-0386, both of OverlayFS, a user makes a file with the bit, or with capabilities, in a file system of its own, and the kernel copies it out as if root had made it.

In both cases the change of credentials is one that the kernel allows. What is wrong is the program.

## Decision Drivers

* No list of the set-user-ID programs of a system. Each distribution has its own, and packages add more.
* Ordinary programs with a small capability must stay quiet. `ping` with `cap_net_raw` is one, wherever it is.
* The answer has to be in what the kernel says at the moment of the change, so that a replay reaches the same one.

## Considered Options

1. Compare with a list of the set-user-ID programs that the system had when the sensor started
2. Report the moment when the bit or the capability is put on a file
3. Check who controls the program, when it gives root to a process

## Decision Outcome

Chosen option: "Check who controls the program, when it gives root to a process".

A system is installed with its programs of this kind owned by root, in directories where only root can write. The sensor asks for the same.

**When.** A process became root by the execution of a program, or the execution gave it a capability that leads to root. Those are the capabilities that are enough to take all the others by a known way: `cap_setuid`, `cap_dac_override`, `cap_sys_admin`, `cap_sys_module` and eight more. The rest open one door each, and are given to programs of ordinary users for that.

**What is checked.** The kernel side reads the owner, the group and the mode of the program that gave the privileges and of the directory it is in, and its path, at the instant the credentials are installed.

* **`critical`**: the program belongs to somebody other than root, or somebody else can write it. A program of root has no reason to be like that. Writing to a file takes its bit and its capabilities away, so this is not about changing it. It is about who made it.
* **`high`**: the program is as it should be, and its directory belongs to somebody else, or everybody can write there. It is the shape of a planted copy, but also that of a program that somebody built in their home and gave to root by hand.

On a mount that maps ids a file can belong to root and be written on disk as the file of another user. The kernel runs a set-user-ID program as its owner, so if it runs as root and the disk says somebody else, that is how root is written there, and it is taken as root for the program and for its directory.

A directory that a group can write is not reported. `/usr/local/bin` belongs to the group `staff` on some systems.

**The rule.** It is called `untrusted-program`, or P4. It is checked for every change of credentials, whatever P1 says about it, so an exception for one does not hide the other.

### Consequences

* Good, because the backdoor is found when it is used, by whoever and however late, without having seen it being made.
* Good, because the alert has the path of the program. `program=` is the file to remove.
* Bad, because a copy that is planted in `/usr/bin` looks like any other program there. To put it there one must be root, and what is needed then is a check of the files of the packages, which other tools do.
* Bad, because only the nearest directory is looked at. A directory of root made inside one of a user passes.
* Bad, because a program with capabilities on a mount that maps ids is judged by the owner on disk. Nothing in the record says who that is on the mount.
* Bad, because a set-user-ID program that is not of root gives the privileges of another user, and that is not looked at.
* Neutral, because a critical finding cannot be excepted. An exception names a file by its identity, and only files under the control of root have one that can be trusted ([ADR 0009](0009-exceptions-by-file-identity.md)). The way to accept such a program is to give it to root.

### Confirmation

* `TestAProgramThatGivesRootMustBeUnderTheControlOfRoot` runs programs of several owners, in directories of several kinds, with the bit and with capabilities.
* `TestASetUserIDProgramOnAMountThatMapsIDsIsReportedWithTheUserItRunsAs` runs one on a mount that maps ids, and nothing may be raised.
* The [escalations](../escalations.md) `run-planted-program` and `run-capable-program`.
* The set-user-ID programs of the system in the tests of [ADR 0015](0015-code-with-given-privileges-must-be-of-root.md), about which nothing may be raised.

All of them run on every kernel of the matrix.

## Pros and Cons of the Options

### A list taken when the sensor starts

* Good, because it also finds a copy in `/usr/bin`.
* Bad, because the disk has to be walked, and every upgrade changes the list.
* Bad, because what was planted before the sensor started is on the list.

### Report when the bit is put on a file

* Good, because it is earlier.
* Bad, because every package manager does it, with nothing to tell one from the other at that moment.
* Bad, because the bugs of OverlayFS do not do it. The file comes with the bit.

### Check who controls the program

* Good, because it needs no memory of what was there before.
* Bad, because of what is planted among the programs of the system, listed above.
