---
status: accepted
date: 2026-12-23
---

# Group signals into incidents rooted at a process, and alert when one opens or gets worse

## Context and Problem Statement

A detection that is checked at every exec and fork fires many times for one intrusion. A shell whose standard descriptors are a connection hands them to everything it starts: each command typed into it satisfies the first detection again, at its creation and at its execution. A session of a hundred commands would be two hundred alerts that all say the same.

What should the operator be told, and when?

## Decision Drivers

* One intrusion should be one thing to look at.
* What is told must not depend on the time of day or on how fast the events arrive: a recording must replay to the same alerts.
* A second, worse fact about the same intrusion must not be swallowed.
* The memory the sensor spends on this is decided by the watched machine and must have a bound.

## Considered Options

1. One alert for every time a rule fires
2. Suppress repeated alerts for a time
3. Incidents rooted at a process, with an alert when one opens or gets worse

## Decision Outcome

Chosen option: "Incidents rooted at a process, with an alert when one opens or gets worse".

The first time a rule fires on a process that belongs to no incident, an incident is opened with that process as its root. Every process the root creates afterwards, and every process those create, belongs to it, whether or not a rule fires on them. A signal on a member is counted in the incident and raises an alert only when it makes the incident worse: a higher severity than any seen in it, or a rule it had not tripped. The incident is closed when its last process exits.

A process whose creation was not seen is tied to the incident of the nearest process it descends from, found through the process table. A pid that comes back with another start time means that the member that had it is over, even if its exit was lost.

There is a bound on open incidents and on the processes tied to them. When it is reached, a process a rule fired on makes room by giving up the incident that has been quiet the longest, which is counted. A process that only inherits its membership is not remembered instead: a suspect that creates processes without end must not be able to push the other incidents out.

### Consequences

* Good, because a remote shell is one alert, with the number of signals behind it.
* Good, because later detections join the same story: a process that becomes root inside a remote shell makes that incident worse instead of opening an unrelated one.
* Good, because nothing depends on a clock, so replaying a recording gives the same alerts and the logic can be tested without a kernel.
* Bad, because a long-lived process that raises an alert keeps its incident open, and a second intrusion in the same tree at the same severity adds signals without a new alert. A legitimate service with that shape needs an exception, not an open incident.
* Bad, because an incident given up under pressure is opened again by its next signal, as a new one.
* Bad, because membership follows creation. A process that receives a descriptor from a suspect without descending from it is a separate incident.

### Confirmation

The unit tests of `internal/app/detect` feed streams of events to the engine and check when it alerts, what joins what, and that the bounds hold for random streams. The integration tests run a shell on a connection that creates a child and runs two programs, and expect one alert and at least four signals.

## Pros and Cons of the Options

### One alert for every time a rule fires

* Good, because nothing is kept between events.
* Bad, because the volume hides the one line that matters and teaches the operator to ignore the sensor.

### Suppress repeated alerts for a time

* Good, because it is simple and bounded.
* Bad, because the result depends on timing: the same recording gives different alerts at a different speed.
* Bad, because it groups by time, not by cause. Two unrelated shells inside the window are merged and one slow session is split.

### Incidents rooted at a process

* Good, because the grouping follows the cause: what the suspect process started.
* Bad, because it needs state per process, with a bound and a policy for when it is full.
