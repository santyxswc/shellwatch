---
status: accepted
date: 2026-12-23
---

# The other end of a file is asked for when it is needed, and the answer is an event

## Context and Problem Statement

A shell that is driven through a pipe or a pseudo-terminal shows nothing of the network on its own descriptors: `mkfifo` with `nc`, `ncat -e`, `socat` with a pseudo-terminal. The connection belongs to another process, the one that holds the other end of the pipe. The events of a process say what its standard descriptors are. They do not say who holds the other end, and they cannot say what a process opened after it started, which is when a relay makes its connection.

Only the tables of open files know both. How does the sensor learn it, without giving up that a recording replays to the same alerts?

## Decision Drivers

* The answer must not depend on how the files got there, as with the first detection ([ADR 0002](0002-invariants-not-sequences.md)).
* A relay connects after it starts, so what it holds has to be read when the question comes up, not when the relay was created.
* The cost must be bounded by the sensor, not by what the watched machine does.
* Everything above the kernel must stay testable from a recording, with neither a kernel nor root ([ADR 0003](0003-kernel-user-boundary.md)).
* The same object must load from 5.15 on ([ADR 0001](0001-supported-kernels.md)).

## Considered Options

1. Follow every pipe, socket and duplication as it happens
2. Read `/proc/<pid>/fd` from user space
3. Walk the tables of open files with a BPF iterator when there is a question, and hand the answer on as an event

## Decision Outcome

Chosen option: "Walk the tables of open files with a BPF iterator when there is a question, and hand the answer on as an event".

**The question.** It names files, processes, or both. The iterator visits every open file of every process and reports:

* a file that is one of the files named, or whose other end is: this is who holds a pipe, and who is at the far side of a socket or of a pseudo-terminal;
* of a process named, its pipes and its sockets of the internet families: this is whether a holder has a connection.

The files named go into one BPF map and the processes into another. A file that is not wanted is dismissed after its identity is read, and only what is reported is described in full.

**The other end.** The two ends of a pipe are the same inode, so the identity already reported for a descriptor is enough; which end a process holds is in the flags the file was opened with. Two kinds of file have another end that is a different file, and for those the iterator reports the identity of it: the socket a UNIX socket is connected to, and the terminal side of the master of a pseudo-terminal, which is the `/dev/pts/N` a program opens.

**The answer is an event.** The source takes a question and serves its answer from the same place events come from, before whatever waits in the ring. So the answer goes through the same sinks as any event and is written to a recording, format version 5. A replay finds the answer in the stream at the place it had, and asks nothing. Whoever asks must therefore decide from the events it is given and not from the fact that it asked.

**Time.** A question can name the earliest time it may be answered. A question that names nothing is answered with nothing at that time, which is how the one who asks gets called back later without a clock of its own.

**Bounds.** One question names at most 1024 files and 1024 processes, one answer carries at most 4096 open files, and 64 questions can wait. What does not fit is cut and the answer says so; a question that cannot wait is dropped and counted.

### Consequences

* Good, because it reads the state and not its history: a descriptor that was duplicated, inherited or received over a socket is held all the same.
* Good, because nothing runs in the kernel while there is no question, and the hooks of the life of a process stay as they were.
* Good, because the detection that uses it replays from a recording exactly as the first one does.
* Good, because the program is small and uses only what a 5.15 kernel has.
* Bad, because an answer is true at some instant after it was asked and not at the instant of the event that raised the question. A process that is gone by then is not in it.
* Bad, because a walk visits every open file of the machine. It takes time in proportion to that number, so whoever asks has to ask seldom.
* Bad, because pipes and sockets are identified by an inode number that the kernel takes from a counter of 32 bits. Two that are open at the same time can in principle share a number after the counter wraps.
* Bad, because the terminal side of a pseudo-terminal is recognised only when it was opened as `/dev/pts/N`. A device node made by hand for the same terminal is another inode.

### Confirmation

`internal/adapters/ebpfsource/holders_kernel_test.go` runs on every kernel of the matrix. It makes a pipe, a pseudo-terminal and a pair of UNIX sockets with ordinary system calls, starts a program on one end of each, and asks who holds what the kernel said the standard input of that program is: both ends must come back, each with the right number, the right direction and the right other end. It also checks that of a process only its pipes and its network sockets are listed, and that a question is answered at its time and in its turn.

## Pros and Cons of the Options

### Follow every pipe, socket and duplication as it happens

* Good, because the answer would be known at the instant of every event.
* Bad, because it is the sequence of system calls that [ADR 0002](0002-invariants-not-sequences.md) set aside: `pipe`, `dup`, `fcntl`, `socketpair`, `open` of a FIFO, a descriptor sent over a socket, and whatever comes next.
* Bad, because it costs on every one of those calls, on a machine where almost none of them matter.

### Read `/proc/<pid>/fd` from user space

* Good, because it needs no kernel program.
* Bad, because it names files by a text, `pipe:[123]`, that has to be parsed and says nothing about the other end of a socket or of a pseudo-terminal.
* Bad, because it is one directory per process and one link per file, read at different instants.
* Bad, because the sensor would see the files through its own mount and pid namespaces.

### Walk the tables of open files with a BPF iterator

* Good, because one pass reads every table from the kernel's own structures, with the identities the events already use.
* Good, because the filter runs where the data is, so what crosses to user space is only what was asked.
* Bad, because of the cost of a pass, as said above.
