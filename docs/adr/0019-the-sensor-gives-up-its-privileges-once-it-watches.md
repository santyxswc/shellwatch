---
status: accepted
date: 2026-12-23
---

# The sensor gives up its privileges once it watches

## Context and Problem Statement

To load its programs into the kernel the sensor needs privileges that are close to those of root. Then, for as long as it runs, it reads what the watched system says: names, paths and arguments that an attacker may have chosen to break whoever reads them.

A sensor is a good target. It runs everywhere, all the time, and with privileges. How much of that does it need, and until when?

## Decision Drivers

* The part that reads hostile data should have no privileges at all.
* What it gives up should be given up for good, and in every thread.
* If a kernel needs more than was kept, that has to be known at the start and not when an alert is missing.
* One program, and nothing to set up between two.

## Considered Options

1. Run as root and rely on the hardening of the service
2. Two processes: one that loads and holds the maps, and one without privileges that reads
3. One process that gives up its capabilities when everything is attached

## Decision Outcome

Chosen option: "One process that gives up its capabilities when everything is attached", together with a service that never runs as root.

**What is needed, and until when.** Loading and attaching need `CAP_BPF` and `CAP_PERFMON`. The path of a program that was already running is read from `/proc`, and that needs `CAP_SYS_PTRACE`. After that the sensor only uses what it has open: the ring, some maps and an iterator. Since Linux 5.19 the kernel asks for no capability to do that. An older one, with `kernel.unprivileged_bpf_disabled` set, asks for `CAP_BPF` at every use. The sensor keeps that one below 6.1, which is the first version after the change that it is tested on.

**When.** After the output is open and before the first event is read. What was already running is read before, with privileges: that is the one part that reads names of others with them, and it cannot be done without.

**It is tried at once.** The sensor reads the counters of losses and opens the iterator right after giving up its capabilities. If the kernel refuses, it ends with an error. It does not go on half blind.

**In every thread.** Linux keeps capabilities by thread, and a Go program has many. The runtime of Go can make a system call in all of them, but only in a program without the C library. The released binary has none. A build that has it says that it keeps its privileges.

**No way back.** `no_new_privs` is set, so executing a set-user-ID program gives nothing.

**The service.** It has a user of its own that exists while it runs, three capabilities, no network, nothing to write to, no program to execute but itself, and a filter of system calls. The list is in [docs/service.md](../service.md).

### Consequences

* Good, because a mistake in the code that reads events is one in a process that can do next to nothing: no capabilities, no network and no file to write.
* Good, because it needs no second process and no protocol between two.
* Bad, because the descriptors stay open. Whoever takes the process over can still read the events, empty the ring and change the maps that are open, so the sensor can be made blind. It cannot be made to load a program.
* Bad, because the exceptions cannot be read again and nothing can be attached later. Either takes a restart.
* Neutral, because with `sudo shellwatch run` the user is still 0. It has no capabilities, and it still owns the files of root. The service is the way to run it for long.

### Confirmation

* A test on the six kernels runs the sensor as an ordinary user with the three capabilities, has it give them up, and checks every thread, that it still sees an execution and answers a question, and that it can load nothing.
* A job of the CI installs the service under systemd, checks its user, its capabilities and its filter, attacks it and reads the alert from the journal.

## Pros and Cons of the Options

### Run as root and rely on the hardening of the service

* Good, because nothing has to be written.
* Bad, because it protects only those who use the service, and `CAP_BPF` with `CAP_PERFMON` can read all the memory of the kernel for as long as the sensor runs.

### Two processes

* Good, because the one that reads never had a privilege.
* Bad, because the reader needs the ring and the maps, and the descriptors that give them are the same ones that the single process has left.
* Neutral, because it would let the exceptions be read again. Nothing asks for that yet.
