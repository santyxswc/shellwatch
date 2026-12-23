---
status: accepted
date: 2026-12-23
---

# Detect with invariants of kernel state at chokepoints, not with sequences of system calls

## Context and Problem Statement

The textbook way to detect a reverse shell is to watch for a sequence: a process calls `connect`, then `dup2` puts the socket on file descriptors 0, 1 and 2, then it calls `execve` on a shell. The same style applies to privilege escalation: watch the calls that change user ids and compare against a list of programs allowed to make them.

Published research keeps finding the same weaknesses in sensors built this way. Arguments read at system-call entry can be changed by another thread before the kernel uses them. Operations submitted through io_uring never pass the system-call tracepoints. On x86-64 the per-call tracepoints do not fire for 32-bit system calls made by a 64-bit process. And each step of a sequence has equivalents: `dup3`, `fcntl(F_DUPFD)`, a descriptor inherited from a parent or received over a UNIX socket.

What should a detection be written against, so that it does not depend on which of these paths the attacker took?

## Decision Drivers

* A detection must hold whichever system call, ABI or submission mechanism produced the state.
* What is read must be what the kernel acts on, with no window in which the process can change it.
* The same check should cover variants nobody listed, such as a bind shell next to a reverse shell.
* The checks must be cheap enough to run on every process creation.
* False positives decide whether a sensor is kept switched on.

## Considered Options

1. Sequences of system calls tracked per process
2. Invariants of kernel state, checked at chokepoints
3. Only LSM hooks, through BPF LSM

## Decision Outcome

Chosen option: "Invariants of kernel state, checked at chokepoints".

A detection is a property that must hold of the kernel's own objects, checked at a point every relevant path goes through:

* at exec and at fork, read from the process's file table what standard input, output and error really are;
* when credentials are committed, compare the old ones with the new ones and ask whether the kernel's rules allowed the change;
* when a file is mapped as executable, look at who the process is and who owns the file.

The chokepoints are hooked where the kernel itself funnels everything: scheduler tracepoints for process lifecycle, `commit_creds`, and the `security_*` functions that SELinux and AppArmor decide in. No program is attached to a system-call tracepoint.

BPF LSM programs would be the natural way to attach to the security hooks, but they only run when `bpf` is in the list of active security modules, and Ubuntu does not enable it by default. Detection therefore uses tracing programs on the same functions, and BPF LSM is kept for an optional blocking mode later.

### Consequences

* Good, because how the socket got onto standard input no longer matters. `dup2`, `dup3`, `fcntl`, inheritance, a 32-bit system call and io_uring all end in the same state, and it is the state that is read.
* Good, because nothing is read from user memory at system-call entry, so there is no time-of-check to time-of-use window to race.
* Good, because the allow-list of programs that may become root disappears. A transition is judged by whether the kernel's rules permitted it, so `sudo` passes by construction and an exploit that goes through `pkexec` does not hide behind its name.
* Bad, because a state is only seen at the next chokepoint. A shell that has a socket on its standard streams and never forks or executes anything is not noticed until it does. That window has to be measured and published.
* Bad, because reading kernel structures ties the programs to their layout. CO-RE relocations and the kernel test matrix absorb most of that, not all.
* Bad, because some attacks leave every invariant intact. Overwriting the page cache of a setuid binary and then running it through the normal path is one; it is documented as a limitation.

### Confirmation

Each detection will have entries in an evasion matrix, `docs/evasion.md`, where every known way around this kind of sensor is tried against it and the measured result is recorded, including the ones that get through. Integration tests create the state directly, for example a process started with a connected socket as its standard input, so they exercise the invariant on every kernel of the matrix without any attack tool.

## Pros and Cons of the Options

### Sequences of system calls

* Good, because it is simple to explain and the events are easy to obtain.
* Good, because the alert can show the steps in order.
* Bad, because every step has equivalents, and the list of equivalents grows with the kernel.
* Bad, because system-call tracepoints miss 32-bit calls on x86-64 and everything done through io_uring.
* Bad, because arguments that are pointers into user memory can change between the check and the use.

### Invariants at chokepoints

* Good, because one check covers every path that leads to the state.
* Good, because what is read is kernel memory describing what will run.
* Bad, because detection waits for the next chokepoint.
* Bad, because it requires knowing the kernel's data structures and following their changes.

### Only LSM hooks, through BPF LSM

* Good, because the hooks are the kernel's own decision points and a program can also deny the operation.
* Bad, because it is not active by default on Ubuntu, so a sensor built only on it would not load on a large share of machines.

## More Information

* Rex Guo and Junyuan Zeng, "Phantom Attack: Evading System Call Monitoring", DEF CON 29, 2021.
* Amit Schendel, "io_uring Is Back, This Time as a Rootkit", ARMO, 2025.
* Artem Dinaburg, "Pitfalls of relying on eBPF for security monitoring (and some solutions)", Trail of Bits, 2023.
* Lorenzo Stella, "On Bypassing eBPF Security Monitoring", Doyensec, 2022.
