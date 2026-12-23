---
status: accepted
date: 2026-12-23
---

# A direct shell is any internet socket on a standard descriptor that is not listening, whatever the program is called

## Context and Problem Statement

The first detection, R1, looks for a program that takes its commands from the network or sends its output there: the reverse shell and the bind shell. [ADR 0002](0002-invariants-not-sequences.md) fixed where it is checked, on descriptors 0, 1 and 2 at every exec and fork, and for the processes already running when the sensor starts. It left open what exactly counts.

Two things make the answer less obvious than "a shell with a socket on standard input".

The name of a program is chosen by whoever starts it. A copy of a shell under another name, an interpreter nobody listed and a program written for the occasion all read commands just as well.

Sockets on standard descriptors are also ordinary. The output of a service under a supervisor is usually a socket of the machine itself, to the journal. A FastCGI server receives the socket it accepts on as descriptor 0, which the specification names `FCGI_LISTENSOCK_FILENO`, and inetd hands a `wait` service its listening socket the same way.

Which descriptors are a signal, and how much should the identity of the program weigh?

## Decision Drivers

* The detection must hold for a program under any name and at any path.
* One check should cover the variants: reverse and bind, TCP and UDP, IPv4 and IPv6, a shell that answers and one that works blind.
* What common software does every minute must not raise alerts, or the sensor is switched off.
* What is not detected must be known and written down, not discovered by whoever reads an alert that never came.

## Considered Options

1. A known shell whose standard descriptors are a socket
2. A connected TCP socket on all three descriptors
3. Any internet socket that is not listening, on any of the three, with the role deciding the severity

## Decision Outcome

Chosen option: "Any internet socket that is not listening, on any of the three, with the role deciding the severity".

A descriptor is a signal when it is a socket of an internet family, `AF_INET` or `AF_INET6`, and it is not waiting for connections. The severity comes from what the socket can be used for:

| Standard input | Standard output or error | Severity |
| --- | --- | --- |
| socket | socket | high |
| socket | anything else | medium |
| anything else | socket | low |

A program named like a shell or a script interpreter whose standard input is such a socket is one step higher. That is the only place where a name is looked at, and it never decides whether there is an alert.

The details follow from the drivers:

* **Not connected counts.** A socket can be shared by two processes, and the one that does not hold it as standard input can connect it a moment after the other was looked at. A datagram socket receives from anyone once it has a port. So the question is whether the descriptor can carry data to another machine, not whether it does so yet.
* **Listening does not count.** Nothing is read from a listening socket, and a server that inherits one on descriptor 0 is the convention described above.
* **Sockets of the machine itself do not count.** `AF_UNIX` is how a service reaches the journal. A shell driven through a local socket, a pipe or a terminal whose other end leads to the network is a different shape and belongs to the second detection.
* **The three descriptors are judged together.** Input and output on the network is a shell someone talks to. Input alone is one that works blind. Output alone is more often a program sending its results somewhere, and is kept at the lowest severity so that it is on record without demanding attention.

### Consequences

* Good, because a renamed shell, an interpreter that is on no list and a purpose-built program are all detected at high severity, with nothing to keep up to date.
* Good, because the bind shell needs no rule of its own: the accepted connection on the standard descriptors is the same state.
* Good, because the processes already running when the sensor starts are checked the same way.
* Bad, because a service that is given the accepted connection as its standard descriptors by design raises an alert. inetd `nowait` services and units with `Accept=yes` and `StandardInput=socket` work this way, and they are the same state as a bind shell because they are one. They need an exception that names the executable and where it runs, not a name on a list.
* Bad, because a listening socket on descriptor 0 can be taken out of the listening state and connected by another process that shares it. The process that holds it is then not noticed until it next creates a process or executes one. Measured later: some kernels let such a socket be connected, and others refuse and leave it unconnected and no longer listening, which is a signal as well. On all of them the shell is caught at the first program it runs. The [evasion matrix](../evasion.md#a-socket-that-listened) says which kernel did what.
* Bad, because the check happens at exec, at fork and at startup. A program that puts a socket on its own standard descriptors and runs commands without ever creating a process is not seen.
* Bad, because the name is only a hint: a shell started as the interpreter of a script carries the name of the script. (Since [ADR 0011](0011-a-relayed-shell-is-a-shell-whose-two-sides-lead-to-a-connection.md) the name of the file that runs is read too, and for a script that is its interpreter. A copy under another name still has that name.)

### Confirmation

`internal/adapters/ebpfsource/detect_kernel_test.go` creates each state with ordinary system calls and harmless programs and checks the alert that comes out of the whole pipeline, on every kernel of the test matrix: a program started on a connection, each combination of roles and its severity, a shell, a listening socket with a local socket next to it, a bound datagram socket, and a process that was already running. `test/replays/direct-shell.jsonl` is a recording of two shells that connect back over the loopback, and replaying it must give the same two alerts.

The cases listed as bad above are in the [evasion matrix](../evasion.md), each with its measured result, and the [attack corpus](../corpus.md) runs 50 techniques against the detection on every kernel of the matrix.

## Pros and Cons of the Options

### A known shell whose standard descriptors are a socket

* Good, because almost nothing legitimate matches, so there is little to tune.
* Bad, because copying the shell to another name is enough to pass.
* Bad, because the list of shells and interpreters is never complete.

### A connected TCP socket on all three descriptors

* Good, because it is the exact shape of the one-liners everybody knows.
* Bad, because a blind shell, a UDP shell and a shell with its errors sent elsewhere do not match.
* Bad, because a socket connected after the check does not match.

### Any internet socket that is not listening

* Good, because it describes what the descriptor can do instead of one way of using it.
* Good, because the severity carries the difference between the cases instead of hiding the weaker ones.
* Bad, because the legitimate uses of the same state have to be handled with exceptions.

## More Information

* Mark R. Brown, "FastCGI Specification", 1996, for the listening socket passed as descriptor 0.
* `inetd(8)` and `systemd.exec(5)`, `StandardInput=socket`, for services that receive a connection as their standard descriptors.
