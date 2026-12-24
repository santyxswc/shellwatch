---
status: accepted
date: 2026-12-24
---

# Equal alerts that are not urgent are counted after the third

## Context and Problem Statement

[ADR 0008](0008-one-alert-per-incident.md) groups what descends from one process. A routine has no such process: each time it runs it is another tree, and another incident. On the first workstation the sensor ran on, the health check of a container opened a connection with bash and gave it to `grep`. That is a `medium` alert every ten seconds, more than eight thousand a day, all the same.

An exception is the answer for what is known to be legitimate, and somebody has to write it. What should happen until then?

## Decision Drivers

* The alert that matters must not be buried.
* Nothing may become quieter because an attacker repeats it, or because it looks like something that is repeated.
* A recording must replay to the same alerts, so no clock.
* The memory has a bound.

## Considered Options

1. Nothing: the volume is the reason to write an exception
2. Join equal programs in one incident
3. Limit the alerts per minute
4. Count alerts that are equal in everything, and write fewer of them

## Decision Outcome

Chosen option: "Count alerts that are equal in everything, and write fewer of them".

The first three are written, and then the tenth, the hundredth, the thousandth and so on, with the count. It applies to `low` and `medium` only. Equal is meant literally: a digest of the rule, the reasons, the file, the arguments, the user, every program above, the arguments of the parent, the control group and the remote address and port. If any of that is unknown or was cut, the alert is written.

The incidents stay apart. If one that was not written gets worse, the alert about that is written.

### Consequences

* Good, because the health check gives six lines in its first day and not eight thousand.
* Good, because an attacker gains nothing by repeating: what is urgent is always written, and the rest was written three times.
* Bad, because a service that accepts connections is not grouped: the port of the other end is another one every time. It needs an exception.
* Bad, because the count never starts again while the sensor runs. A routine that was seen three times and comes back a month later is only counted.
* Bad, because a digest is kept for up to 1024 different alerts. Past that the oldest is forgotten and is written again.

### Confirmation

The tests in `internal/app/detect/repeat_test.go` change each of those facts, one at a time, and expect the alert to be written.
