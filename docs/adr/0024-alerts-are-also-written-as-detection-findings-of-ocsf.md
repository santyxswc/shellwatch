---
status: accepted
date: 2026-12-26
---

# Alerts are also written as Detection Findings of OCSF

## Context and Problem Statement

[ADR 0018](0018-alerts-for-other-tools-use-the-elastic-common-schema.md) gave the alerts the field names of the Elastic Common Schema, and left the Open Cybersecurity Schema Framework (OCSF) for later. Some of the places where alerts are kept take OCSF and nothing else. Amazon Security Lake keeps everything in it.

Whoever has such a place has to translate each line first. The one who knows what every field means is the sensor.

How should an alert be written in OCSF, and how is it known that what is written is OCSF?

## Decision Drivers

* The two formats say the same. Nothing that one has is missing in the other.
* A line is a document that the schema accepts. That is checked, not believed.
* No new dependency, and no connection to anything, as in ADR 0018.
* The lines with the names of ECS do not change by a byte.

## Considered Options

1. A translation outside the sensor, from the lines that it writes today
2. An event of what the process did, such as Process Activity, marked as an alert
3. A Detection Finding

## Decision Outcome

Chosen option: "A Detection Finding", class 2004 of OCSF 1.10.0, one JSON object per line on standard output, with `-output ocsf`. It is next to `-output ecs`, not in its place.

**The version.** 1.10.0 was the newest one that was released when this was written. 1.11.0 was still being worked on, and a schema that is not finished can change under the lines that were already sent. The version is in every line, in `metadata.version`.

**An incident is one finding.** [ADR 0008](0008-one-alert-per-incident.md) groups what the rules see into incidents, and alerts when one opens and when it gets worse. A finding of the schema has the same life: it is created and then updated. So `finding_info.uid` is the id of the incident, the alert that opens it has the activity `Create`, and every other one has `Update`. There is no `Close`: the sensor does not know when an incident is over. The schema has one word for three changes, so the change is also said in words, in `unmapped.incident.change`.

**What goes where.** The rule is the analytic of the finding, with the techniques and the tactic of MITRE ATT&CK next to it. The machine is the device. The process that the alert is about is the first of the `evidences`, with its file, its command line, its user, its parent and the processes that it descends from, and with its connection, its container and the file that the alert is about. Each relay is one more evidence, with its connection. The actor is that same process and the user that it was. The table is in [docs/alerts.md](../alerts.md#the-same-alerts-in-ocsf).

**What the schema has no name for** is under `unmapped`, which is the place that the schema gives to a source. The names there are the ones that the same fields have under `shellwatch` in the other format, so that somebody who knows one finds them in the other.

**Profiles.** The schema adds attributes to a class with profiles. Two are used: `host`, for the device and the actor, and `datetime`, for the times as text. A time of the schema is a number of milliseconds. The sensor knows the nanosecond, and with `datetime` it can say it. The profile for security controls is not used. It is about what a control did with what it saw, and the sensor does nothing: it watches. The one time that it does, when it refuses an execution, is in [ADR 0023](0023-a-shell-on-a-connection-can-be-refused-before-it-runs.md#a-refusal-is-an-event).

**The tactic.** The schema asks for the name of a technique and for its tactic, and a rule has only the id of the technique. The writer has a table for the techniques of the rules. A technique can serve several tactics. The table has the one that the rules are about: execution for the shells, and privilege escalation for the rest.

**The two ends of a connection.** As in ADR 0018, the source is the end on this machine. The schema asks who made the connection, and the answer is `Unknown`.

**Losses.** A line that says that the sensor lost events is not a finding. The schema has a class for an error that an application reports about itself, Application Error, class 6008, and a loss is written as one. It is in the same stream, for the reason of ADR 0018.

**How the sensor is doing.** `-metrics` writes the counts of a run every few minutes. The schema has no class for the numbers of a program about itself. The classes that are near are about a device or about one event. Writing those lines with other names in the same stream would give whoever reads it documents of two schemas. So they are not written, and `-metrics` is refused with `-output ocsf`. The service keeps writing ECS.

**The length of a line.** The rule is the one of the other format, and the code is the same: under 41 KiB, and the farthest ancestors and the last relays are left out and counted. `metadata.is_truncated` says it too, which is what the schema has for it.

### Consequences

* Good, because a place that takes OCSF takes the alerts as they come.
* Good, because one incident is one finding there, and not as many as it had alerts.
* Good, because the two writers share what does not depend on the schema: the text, the ids and the length of a line. A change there is a change in both.
* Bad, because a line says many things with numbers, and is hard to read without the tables of the schema. The numbers at the top of a document have their name written next to them. Most of those inside it do not.
* Bad, because a line is longer than the one with the names of ECS: the id of a process is in three places, and a file has its name next to its path. In the worst case fewer ancestors fit.
* Bad, because a relay is in two places: its process and its connection are an evidence, and which side of the shell it holds is under `unmapped`. The id of the process joins them.
* Bad, because there is no line that says that the sensor is alive. Whoever needs it uses the other format.
* Neutral, because the schema says that nobody should count on the form of what is under `unmapped`, and that an extension is the better way. An extension is a schema of our own to publish and to keep. It can come later without changing the rest of a line.
* Neutral, because a replay knows neither the machine nor the run. The device is missing, and the ids of findings and of processes are unique only within the recording.

### Confirmation

* A copy of the JSON Schema of both classes, as the server of the schema gives it for 1.10.0 with the two profiles, is in the repository. A test checks against it every document that the writer makes: an alert of each rule, the alerts of the recordings, the longest alert that can be made, and a loss. The test fails if the copy uses a word of the JSON Schema language that it does not know.
* The same test checks what a JSON Schema does not say: that the type of a document is made of its class and its activity, that a time is in milliseconds, and the form of a time as text.
* One alert of each rule and one loss are compared with files that were reviewed.
* On 2026-12-26 those eight files were sent to the validator of the server of the schema, and it found no error in them. They hold made-up values only. This is not repeated by the tests, which talk to nobody.

## Pros and Cons of the Options

### A translation outside the sensor

* Good, because the sensor stays as it is.
* Bad, because whoever writes it has to learn what each field means, and has to follow every change of them.
* Bad, because one more program stands between the alert and the place where it is kept.

### An event of what the process did, marked as an alert

* Good, because the event has a place of its own for the process, and its lines are short.
* Bad, because an alert is about a state and not about one thing that was done. The same rule fires on an execution, on a list of what was running and on an answer of the kernel.
* Bad, because every alert would be a thing of its own. The incident, which is what a person looks at, would be lost.

### A Detection Finding

* Good, because it is the class that the schema has for what a detection finds, and it has the life of an incident.
* Good, because the class that it replaced, Security Finding, is deprecated since 1.1.0. This one is not.
* Bad, because the process is one level down, inside a list of evidence, and a query has to go there.
