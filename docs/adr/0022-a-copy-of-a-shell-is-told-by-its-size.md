---
status: accepted
date: 2026-12-24
---

# A copy of a shell is told by its size

## Context and Problem Statement

[ADR 0011](0011-a-relayed-shell-is-a-shell-whose-two-sides-lead-to-a-connection.md) asks the kernel about the processes that are named like a shell or an interpreter. Copying the shell first, `cp /bin/sh worker`, was enough to stay off that list. It was measured in the corpus and written down as a limit.

What else, that is cheap to read and that a copy keeps, says that a program is a shell?

## Decision Drivers

* Asking about every process of every pipeline costs a walk of all open files for each, and ADR 0011 set it aside.
* A sensor that has given up its privileges cannot open the program of another user.
* A recording must replay to the same alerts.
* No new alert for what is not a shell.

## Considered Options

1. A hash of the program
2. The size of the program
3. Strings or symbols inside the program

## Decision Outcome

Chosen option: "The size of the program".

The kernel programs report the size of the file that a process runs, next to its identity. The engine remembers the size of every program that is named like a shell or an interpreter, when only root can change its file. A process that runs a file of the same size under another name is treated as that shell: its arguments are read the way that shell reads them, and if it takes its commands from a pipe, a local socket or a terminal, the kernel is asked who is at the other end.

The size decides who is asked about, and nothing else. The alert still needs both sides to lead to a connection, and it says that it was the size and not the name.

### Consequences

* Good, because the cheapest way around the second detection no longer works, nor does a hard link.
* Good, because there is no list of sizes to keep: each machine, and each image of a container, teaches its own.
* Good, because everything comes from the events, so a recording replays to the same alerts.
* Neutral, because another program can have the size of a shell. It costs a question.
* Bad, because one byte more at the end of the copy is enough. It raises the price from a command that an attacker may use without thinking to one they have to know about.
* Bad, because a shell that never ran on the machine under its own name is not known. The attacker who brings one is not found by it.
* Bad, because a copy that was already running when the sensor started is only told if a shell of its size was described before it.

### Confirmation

`socat-renamed-shell` in the attack corpus, on every kernel of the matrix, and the tests of `internal/app/detect/likeness_test.go`.

## Pros and Cons of the Options

### A hash of the program

* Good, because it cannot be mistaken.
* Bad, because the file has to be read, by a process that has no right to, or in the kernel, where the sensor has no way to do it on all the versions it supports.
* Bad, because one byte more changes it too.

### Strings or symbols inside the program

* Good, because a byte more would not matter.
* Bad, because the file has to be read as well, and what is looked for is one more list to get around.
