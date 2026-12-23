---
status: accepted
date: 2026-12-23
---

# Alerts for other tools use the Elastic Common Schema

## Context and Problem Statement

The sensor prints its alerts for a person at a terminal. In an operation nobody looks at that terminal. The alerts go to a place where those of many machines and of many tools are searched together, and rules are written over them.

In which form should they get there?

## Decision Drivers

* Somebody who has never seen this sensor should be able to search its alerts.
* An alert has to be complete. Whoever reads it cannot go back to the machine.
* No new dependency, and no connection to anything. The sensor is privileged and should not talk to the network.
* Text that the watched system chose must not do anything to whoever looks at it.

## Considered Options

1. A format of our own, documented
2. The Open Cybersecurity Schema Framework (OCSF)
3. The Elastic Common Schema (ECS)

## Decision Outcome

Chosen option: "The Elastic Common Schema", version 9.6.0, one JSON object per line on standard output, with `-output ecs`.

**What goes where.** Every field that the schema has a name for has that name: the process, its parent, its users and its arguments, the two ends of the connection, the file that an alert is about, the container, the rule and the technique of MITRE ATT&CK. The rest is under `shellwatch`: the incident, the lineage, the relays, both sets of credentials. The schema recommends the name of the product for fields of its own, because it never uses one itself. The table is in [docs/alerts.md](../alerts.md).

**What is said about time and identity.** A pid is used again, so `process.entity_id` is made of the id of the boot, the pid and the start of the process. `event.id` is made of an id of the run and a number, so an alert that was delivered twice is one alert.

**The two ends of a connection.** `source` is the end on this machine and `destination` the other one, always. The sensor does not know which of the two made the connection, and in a bind shell it was the other one. `network.direction` is left out for the same reason.

**Losses are written too.** When the sensor lost events it says so in the same stream, with `event.dataset` set to `shellwatch.loss`. Otherwise a search that finds nothing could not tell a quiet machine from a blind sensor.

**Text.** Everything is printable ASCII, as in the recordings: the rest is written as escapes. Bytes that are not text are replaced, because the tools that read this take only text. The recording has them.

### Consequences

* Good, because a search for an address or a command line that exists already finds these alerts.
* Good, because the sensor writes to its standard output and nothing else. What carries the lines away is a program without its privileges.
* Bad, because the schema has one place for one process, and an alert is often about several. The others are under `shellwatch`, where only somebody who knows the sensor looks.
* Bad, because the schema changes. The version is in every line, and a test compares the names with those of that version.
* Neutral, because a replay does not say on which machine the recording was made. Those fields are missing, and `process.entity_id` is unique only within the recording.

### Confirmation

* A test compares every field of alerts of all the rules with the list of fields of ECS 9.6.0: its name, its type and whether it may be a list.
* The alerts of the recordings of the repository are compared with files that were reviewed.

## Pros and Cons of the Options

### A format of our own

* Good, because it can say exactly what the sensor knows.
* Bad, because each reader has to write a translation first.

### OCSF

* Good, because no single product is behind it, and it has a class for the finding of a detection.
* Bad, because its numbers for classes and activities make a line hard to read without the tables.
* Neutral, because it can be added next to this one. It is on the list for after 1.0.

### ECS

* Good, because many tools take it as it is, and the names say what they are.
* Bad, because it is led by one company.
