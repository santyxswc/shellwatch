# Alerts for other tools

`-output ecs` writes the alerts as JSON Lines: one object per line on standard output, with the field names of the [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) 9.6.0. It is meant for a program that collects logs. The reasons are in [ADR 0018](adr/0018-alerts-for-other-tools-use-the-elastic-common-schema.md).

```console
$ sudo shellwatch run -output ecs -exceptions /etc/shellwatch/exceptions.yaml
$ shellwatch replay -output ecs recording.jsonl     # the same alerts from a recording, with no privileges
```

The [service](service.md) does the first of these and leaves the lines in the journal.

An alert is written when an incident opens and again when it gets worse, as in the text output. Everything is printable ASCII. What the watched system chose, such as a name or an argument, cannot do anything to the terminal of whoever looks at it.

## Fields of the schema

| Field | What it holds |
| --- | --- |
| `@timestamp` | When the kernel saw it |
| `event.kind` | `alert`, or `event` for a loss |
| `event.dataset` | `shellwatch.alert` or `shellwatch.loss` |
| `event.action` | `incident-opened`, `incident-escalated`, `incident-located`, `incident-repeated` or `events-lost` |
| `event.category`, `event.type` | `intrusion_detection` and `process`, and `info`. A loss has none |
| `event.severity` | 21 for low, 47 for medium, 73 for high and 99 for critical: the highest of the incident so far, not only of this rule. A loss has 47 |
| `event.reason`, `message` | What was seen, in words |
| `event.id`, `event.sequence` | An id that no other alert has, and the number of the line in this run. A replay writes no id: sending the same recording twice gives every alert twice |
| `rule.id`, `rule.name`, `rule.description` | The rule that raised it: `R1`, `direct-shell`. `event.code` is the same as `rule.id` |
| `threat.technique.id`, `threat.technique.subtechnique.id` | The techniques of MITRE ATT&CK that the rule stands for |
| `process.*` | The process that the alert is about, as it was at that instant. `entity_id` is unique across machines and boots; in a replay, only within the recording |
| `process.executable` | The path that was executed. For a link or a script it is that of the link or the script, and `shellwatch.image` is the name of the file it led to. For a process that was there before the sensor it is the path of the image. It is missing when the path was relative or did not fit, and when the alert came in the middle of an execution. In an alert about credentials `shellwatch.program` is what was being executed then, and in one about code `file.path` is the file |
| `process.user.id`, `process.real_user.id` | Its effective and its real user. In an alert about credentials (P1, P2 and P4) they are the ones it has after the change |
| `user.id`, `user.effective.id` | The real user of the process, and the one it acts as. In an alert about credentials, the real one is from before the change and the effective one from after it: who it was, and who it became |
| `process.parent.*` | The process that created it |
| `file.*` | The code that somebody other than root controls in an alert of P3, and in one of P5 that is about who controls the file. The program that gave the privileges in an alert of P4. A path that starts with `.../` has lost its beginning |
| `source.*`, `destination.*` | The end of the connection on this machine, and the other one. It says nothing about which of them connected |
| `network.transport`, `network.type` | `tcp`, `udp`, `mptcp` or `sctp`, and `ipv4` or `ipv6` |
| `container.id` | The container of the process |
| `host.hostname`, `host.boot.id`, `agent.*` | The machine, its boot, and the version and the run of the sensor. A replay does not know the machine |

## Fields of the sensor

| Field | What it holds |
| --- | --- |
| `shellwatch.severity` | `low`, `medium`, `high` or `critical`: the highest of the incident so far |
| `shellwatch.incident.*` | The number of the incident in this run, `opened`, `escalated`, `located` (the remote end of its connection was not known when it was opened, and is now) or `repeated`, every rule it has tripped, how many signals it has, and the process it started with. `times` is how many alerts have said exactly the same, this one included |
| `shellwatch.reasons` | The parts of `event.reason` |
| `shellwatch.lineage`, `shellwatch.lineage_complete` | The process and the ones it descends from, the nearest first, and whether it reaches the first process of the machine. A program on an overlay, as those of a container are, has `layer_inode`: the inode of the file in the layer, which is how to find the file that an [exception](exceptions.md#programs-inside-containers) names |
| `shellwatch.lineage_left_out` | How many of the farthest ancestors are not in `shellwatch.lineage`, so that the line stays short. See below |
| `shellwatch.relays` | The processes that carry the bytes between a shell and the network, with the connection of each, and `layer_inode` as above |
| `shellwatch.relays_left_out` | How many relays are not in `shellwatch.relays`, for the same reason |
| `shellwatch.credentials` | The credentials before and after a change, and the capabilities that were gained |
| `shellwatch.program` | The program whose execution changed the credentials |
| `shellwatch.stdio` | What descriptors 0, 1 and 2 were |
| `shellwatch.file`, `shellwatch.image` | The path that was executed, as it was given, and the name of the file it led to |
| `shellwatch.file_truncated`, `shellwatch.args_truncated` | The path, or the arguments, did not fit. `process.args` and `process.command_line` are then not complete, and there is no `process.args_count`. A rule that looks for something that is *not* in the arguments has to look at this field as well: whoever is watched can make them as long as they like |
| `shellwatch.started_by_kernel` | Nobody asked for the program. The kernel started it |
| `shellwatch.trigger` | The kind of event that the rule was checked on |
| `shellwatch.cgroup` | The control group of the process |
| `shellwatch.lost` | How many events of each kind were lost |

## The same alert again

A health check that trips a rule does so every few seconds, and hundreds of equal alerts bury the one that matters. So an alert that says exactly what others said is written three times. After that only the tenth, the hundredth, the thousandth and so on are, with `repeated` as the change and the count in `times`.

It is made so that nobody can hide in it:

- **An alert of high or critical severity is always written.**
- **Equal means equal in everything the sensor knows**: the rule and its reasons, the file that runs, its arguments and its user, every program it descends from, the arguments of the one that started it, the control group, and the address and port it is connected to. Another argument or another address is another alert.
- An alert with something unknown or cut is always written.
- What was not written is in `alerts_repeated`. If a held back incident gets worse, that is written.

To silence something for good, write an [exception](exceptions.md).

## How the sensor is doing

With `-metrics 5m` a line comes every five minutes and one more at the end, with `event.kind` set to `metric` and `event.dataset` to `shellwatch.metrics`. It comes on a machine where nothing happens too. When it stops coming the sensor is gone, and that is worth an alert.

Every number is counted from the start of the run, `agent.ephemeral_id`. A line that is lost takes nothing with it: the next one has it all.

| Field of `shellwatch.metrics` | What it holds |
| --- | --- |
| `uptime_seconds` | How long it has been watching |
| `events`, `events_by_kind` | What it has handled |
| `events_lost`, `events_undecodable` | What did not reach it, and what it could not read. `shellwatch.lost` has the first by kind |
| `alerts`, `incidents`, `signals` | The alerts written, the incidents they belong to, and the times that a rule fired |
| `alerts_repeated` | The alerts that were not written because they repeated one |
| `signals_excepted`, `exceptions` | The times that an exception silenced a rule, in all and for each one. One that never applies is worth removing |
| `questions` | What it asked the kernel about who holds a file, what had no answer, and what did not fit in the queue |
| `processes` | The processes that it knows and that have not ended |
| `given_up` | What it stopped following to stay within its bounds. Above zero, it knows less than it should |
| `cpu_seconds`, `max_memory_bytes` | The cost of the sensor outside the kernel |
| `programs` | For each program in the kernel, the times that it was skipped, and how often it ran and for how long |

The kernel counts the runs and the time only with `sysctl kernel.bpf_stats_enabled=1`, which has a cost of its own. Without it both are zero.

## The length of a line

A line has less than 41 KiB. The journal of systemd breaks a line of 48 KiB in two, and neither half is JSON, so nothing that reads the journal would take the alert. Whoever is watched could bring that about with 64 processes one under the other and names full of control characters. When a line would be too long the farthest ancestors and the last relays are left out, and `shellwatch.lineage_left_out` and `shellwatch.relays_left_out` say how many. Of the path of a program only the last 512 bytes are written, after `.../`. A program that carries the lines somewhere else has to accept that length.

## Losses

When the sensor could not see something it writes a line about it, with `event.dataset` set to `shellwatch.loss`. Alert on that one as well: between two of those lines, no alert does not mean that nothing happened.
