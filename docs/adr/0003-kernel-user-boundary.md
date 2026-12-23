---
status: accepted
date: 2026-12-23
---

# Capture facts in the kernel and decide in user space

## Context and Problem Statement

An eBPF sensor has two halves. Code in the kernel runs at the instant something happens and can read kernel state directly, but it is constrained by the verifier, awkward to test and has to be right on every kernel version. Code in user space is ordinary software, but it learns about things later and only through what the kernel half sent.

Where does each piece of the sensor's logic live?

## Decision Drivers

* What is used as evidence must be read at the moment of the event, before the process can change it.
* The detection logic must be testable without root and without a kernel, or it will not be tested enough.
* The kernel programs have to pass six generations of verifier.
* The order of events across CPUs matters: correlating a fork with the exec that follows it needs it.
* A sensor must know when it has lost events and say so.
* Anything an attacker can write to is part of the attack surface, including BPF maps.

## Considered Options

1. Decide in the kernel: filters, exceptions and verdicts in eBPF, with only alerts sent up
2. Capture in the kernel, decide in user space
3. Capture everything raw in the kernel and reconstruct state in user space from `/proc`

## Decision Outcome

Chosen option: "Capture in the kernel, decide in user space".

The kernel programs capture facts at the instant they happen and send them up. They discard only what is cheap and certain to discard, such as a memory mapping that is not executable. They hold no rules and no exceptions. What is legitimate, what is an exception, how facts correlate and how severe a finding is are decided in Go.

Three choices follow from this:

* **One ring buffer shared by all CPUs.** A BPF ring buffer keeps a single global order of records; a perf buffer has one queue per CPU and leaves reordering to the reader. Each record carries the boot-time clock reading taken by the hook.
* **Losses are counted in the kernel.** When the ring is full, the program increments a per-CPU counter for that kind of record. User space reads the counters and reports them, so output with holes does not look complete.
* **Kernel structures are read with CO-RE probe reads** (`BPF_CORE_READ`), not by dereferencing typed pointers directly. Direct dereference is faster, but what the verifier allows for pointers marked as RCU-protected changed between kernel versions. The probe-read form is accepted unchanged by every kernel in the matrix.

Records are defined once, in `bpf/events.h`. The Go types are generated from that header, so the two sides cannot disagree about the layout.

### Consequences

* Good, because the engine above the kernel is a function of a stream of events. A recording replays through it byte for byte, which is how it is tested in CI without privileges.
* Good, because exceptions do not live in kernel maps, so there is no allow-list that a process with `CAP_BPF` can extend from outside.
* Good, because the programs stay small, which is what keeps them loadable on the oldest kernel.
* Bad, because every process execution crosses into user space, even the vast majority that are of no interest. The cost per event has to be measured and published.
* Bad, because nothing can be blocked: by the time user space decides, the event has happened. A blocking mode would need its verdict computed in the kernel and is a separate decision.
* Bad, because a slow reader fills the ring. The loss counters make that visible; they do not prevent it.

### Confirmation

The integration tests load the programs on every kernel of the matrix and check the facts they report against an independent source, for example the process start time that `/proc` shows. The recording in `test/replays` is replayed by the unit tests and must reproduce its expected output exactly. The decoder of ring records is fuzzed.

## Pros and Cons of the Options

### Decide in the kernel

* Good, because only alerts cross to user space, which is the cheapest design at run time.
* Good, because a verdict in the kernel can block.
* Bad, because the logic has to be expressed in what six verifiers accept, and can only be tested by loading it.
* Bad, because exceptions become map contents, readable and writable by anything with the right capability.

### Capture in the kernel, decide in user space

* Good, because the evidence is taken at the right instant and the reasoning happens where it can be tested.
* Bad, because of the per-event cost and the lack of blocking described above.

### Capture raw, reconstruct from /proc

* Good, because the kernel programs are trivial.
* Bad, because `/proc` is read later, when a short-lived process is already gone and a long-lived one may have changed what it looks like. The evidence would be whatever the process chose to show afterwards.

## More Information

* Andrii Nakryiko, "BPF ring buffer", on why a shared ring preserves ordering and a perf buffer does not.
* Andrii Nakryiko, "BPF CO-RE reference guide".
