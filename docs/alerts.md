# Alerts for other tools

`-output ecs` writes the alerts as JSON Lines: one object per line on standard output, with the field names of the [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) 9.6.0. It is meant for a program that collects logs. The reasons are in [ADR 0018](adr/0018-alerts-for-other-tools-use-the-elastic-common-schema.md).

```console
$ sudo shellwatch run -output ecs -exceptions /etc/shellwatch/exceptions.yaml
$ shellwatch replay -output ecs recording.jsonl     # the same alerts from a recording, with no privileges
```

The [service](service.md) does the first of these and leaves the lines in the journal.

`-output ocsf` writes the same alerts for the tools that take the Open Cybersecurity Schema Framework. It is [at the end](#the-same-alerts-in-ocsf).

An alert is written when an incident opens and again when it gets worse, as in the text output. With `run -block` one is also written the first time an execution is refused in an incident that was already open. Everything is printable ASCII. What the watched system chose, such as a name or an argument, cannot do anything to the terminal of whoever looks at it.

## Fields of the schema

| Field | What it holds |
| --- | --- |
| `@timestamp` | When the kernel saw it |
| `event.kind` | `alert`, or `event` for a loss |
| `event.dataset` | `shellwatch.alert` or `shellwatch.loss` |
| `event.action` | `incident-opened`, `incident-escalated`, `incident-located`, `incident-refused`, `incident-repeated` or `events-lost` |
| `event.category`, `event.type` | `intrusion_detection` and `process`, and `info`. The type is `denied` when the alert is about an execution that the sensor [refused](detections/R1-direct-shell.md#refusing-the-shell). A loss has none |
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
| `file.*` | The code that somebody other than root controls in an alert of P3, and in one of P5 that is about who controls the file. The program that gave the privileges in an alert of P4. The file that a module was read from in an alert of K1. The file of the accounts that was changed in an alert of A1, as it is after the change; a symbolic link has no file yet, and the numbers are zero. The file that was not let run in an alert about a refusal; its path is there only when the process gave a whole one, and `shellwatch.refused.file` has what it gave. A path that starts with `.../` has lost its beginning |
| `source.*`, `destination.*` | The end of the connection on this machine, and the other one. It says nothing about which of them connected |
| `network.transport`, `network.type` | `tcp`, `udp`, `mptcp` or `sctp`, and `ipv4` or `ipv6` |
| `container.id`, `container.name` | The container of the process, and the name that its pod gives it. The name is there only in a pod of Kubernetes, and only once the node has said it |
| `orchestrator.*` | The pod of Kubernetes that the process runs in. `type` is `kubernetes` and `resource.type` is `pod`. `resource.id` is the uid of the pod, which is in the path of its control group. `namespace` and `resource.name` are its namespace and its name, which the sensor reads from the files of the node, and they are missing when the node does not say them. See [kubernetes.md](kubernetes.md#the-alerts) |
| `host.hostname`, `host.boot.id`, `agent.*` | The machine, its boot, and the version and the run of the sensor. A replay does not know the machine |

## Fields of the sensor

| Field | What it holds |
| --- | --- |
| `shellwatch.severity` | `low`, `medium`, `high` or `critical`: the highest of the incident so far |
| `shellwatch.incident.*` | The number of the incident in this run, `opened`, `escalated`, `located` (the remote end of its connection was not known when it was opened, and is now) or `repeated`, `refused` (an execution in it was refused for the first time), every rule it has tripped, how many signals it has, how many executions were refused in it (`refusals`), and the process it started with. `times` is how many alerts have said exactly the same, this one included |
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
| `shellwatch.refused` | The execution that was refused with `run -block`: the path that the process gave (`file`, and `file_truncated` when it did not fit), the name of the file it led to (`image`), and why. `by_file` says that the file is named like a shell, and `by_asker` that the program that asked is. The process of the alert is the one that asked, and it goes on running |
| `shellwatch.asked_by` | In an alert of X1, the program that asked for the execution of the file with no name: the one that the process ran until then. `name` is the name of its file, `executable` its path when one is known, `inode` its inode, and `layer_inode` the inode of the file in its layer when it is on an overlay. It is the program that an [exception](exceptions.md#exceptions-for-a-nameless-program) names. It is missing when the process was not seen to run anything before. The file with no name is in `shellwatch.file` and `shellwatch.image`: the path is what the process gave, such as `/proc/self/fd/3`, and the image is what the kernel calls the file, such as `memfd:name` |
| `shellwatch.module` | In an alert of K1, the module that was put into the kernel. `name` is the name it has there. `from` is `file`, `memory` when the process handed it over from its own memory, or `unknown` when the sensor did not see it. `file` says what kind of file it was when that says something: `kept` with the modules of the running kernel, `nameless` with no name in any directory, or `anonymous`, never in one. `taints` is what the kernel holds against the module: `out-of-tree`, `unsigned` and `forced` by name, and its other bits as one number. `signature` is `valid` when the kernel verified one, `none` when it checks them and found none, and missing on a kernel that does not check. `kernel_release` is the release of the running kernel. The file itself is in `file.*` |
| `shellwatch.bpf_program` | In an alert of K2, the BPF program that was loaded. `id` is the number the kernel gave it, which `bpftool prog show id` takes. `type` is the name of its type, or `type(N)` for one that the sensor does not know. `name` is what its loader called it and `attach_to` the function of the kernel it said it is for: both are the choice of the loader. `instructions` is how long it is |
| `shellwatch.account` | In an alert of A1, the change to a file that says who may log in or who may become root. `path` is the file. `how` is what happened to it: `renamed` when the name went to another file, `opened` when it was made or opened only to write, `written` when it was written where it is, `cut`, `linked` when a file that exists got the name, `linked-out` when the file got a name in another directory, or `symlinked`. `created`, `write_only` and `mapped` are there when they are true: the open made the file, it was only to write, or the file was mapped to be written through memory. `other` is the name the file had before, the name it was given, or where the symbolic link leads. Who the file belongs to is in `file.*` |
| `shellwatch.started_by_kernel` | Nobody asked for the program. The kernel started it |
| `shellwatch.trigger` | The kind of event that the rule was checked on |
| `shellwatch.cgroup` | The control group of the process |
| `shellwatch.lost` | How many events of each kind were lost |

## The same alert again

A health check that trips a rule does so every few seconds, and hundreds of equal alerts bury the one that matters. So an alert that says exactly what others said is written three times. After that only the tenth, the hundredth, the thousandth and so on are, with `repeated` as the change and the count in `times`.

It is made so that nobody can hide in it:

- **An alert of high or critical severity is always written.**
- **Equal means equal in everything the sensor knows**: the rule and its reasons, the file that runs, its arguments and its user, every program it descends from, the arguments of the one that started it, the control group, and the address and port it is connected to. Another argument or another address is another alert. One thing is read differently: a copy that a program runs of itself from a file with no name is another file every time, so for that `low` alert of X1 the file is the program that asked.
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
| `executions_refused` | The executions that were refused. Zero without `run -block` |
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

## The same alerts in OCSF

`-output ocsf` writes each alert as a [Detection Finding](https://schema.ocsf.io/1.10.0/classes/detection_finding) of the [Open Cybersecurity Schema Framework](https://schema.ocsf.io) 1.10.0, with the profiles `host` and `datetime`. It is one object per line too, in printable ASCII, and with the same limit of length. The reasons are in [ADR 0024](adr/0024-alerts-are-also-written-as-detection-findings-of-ocsf.md).

```console
$ sudo shellwatch run -output ocsf -exceptions /etc/shellwatch/exceptions.yaml
$ shellwatch replay -output ocsf recording.jsonl
```

It says what the other format says. Only the lines of `-metrics` are missing: the schema has no class for them, and `-metrics` needs `-output ecs`.

### Attributes of the schema

| Attribute | What it holds |
| --- | --- |
| `class_uid`, `category_uid` | 2004 and 2: a Detection Finding, among the findings. `class_name` and `category_name` say it in words |
| `activity_id`, `type_uid` | 1, `Create`, for the alert that opens an incident. 2, `Update`, for any other: the incident got worse, was located or was repeated, or an execution was refused in it for the first time. `type_uid` is 200401 or 200402. `activity_name` and `type_name` say it in words |
| `time`, `time_dt` | When the kernel saw it: in milliseconds since 1970, and as text with the nanoseconds |
| `severity_id`, `severity` | 2 for low, 3 for medium, 4 for high and 5 for critical: the highest of the incident so far |
| `status_id`, `status` | Always 1, `New`. The sensor does not know when somebody looks at a finding |
| `is_alert` | Always true |
| `action_id`, `disposition_id` | 2 and 2, `Denied` and `Blocked`, in a finding about an execution that the sensor [refused](detections/R1-direct-shell.md#refusing-the-shell) with `run -block`. `action` and `disposition` say it in words. They are missing in every other finding: there the sensor only watched. They are about this alert, not about the incident: a later update of the same finding does not have them, and `unmapped.incident.refusals` has the count |
| `message` | What was seen, in words, as in the other format |
| `metadata.version`, `metadata.profiles` | `1.10.0`, and the profiles that the line uses: `host` and `datetime`, and `security_control` in a finding about a refusal |
| `metadata.product.*` | `shellwatch`, and the version of the sensor |
| `metadata.uid`, `metadata.sequence` | An id that no other line has, and the number of the line in this run. A replay writes no id |
| `metadata.is_truncated` | Part of the line was left out to keep it short. See `unmapped.lineage_left_out` and `unmapped.relays_left_out` |
| `finding_info.uid` | The incident: the id of the run, and the number of the incident in it. All the alerts of an incident have the same. In a replay it is unique only within the recording |
| `finding_info.title`, `finding_info.desc` | The rule and the process, and what the rule saw |
| `finding_info.created_time`, `finding_info.modified_time` | The time of the alert: the first in the alert that opens the incident, the second in the others |
| `finding_info.analytic.*` | The rule that raised it: `uid` is `R1`, `name` is `direct-shell`, `desc` says what it checks. `type_id` is 1, a rule |
| `finding_info.attacks` | The techniques of MITRE ATT&CK that the rule stands for, each with its name and its tactic. One that is a part of another is the `sub_technique` |
| `device.*` | The machine: `hostname`, and `boot_uid` for its boot. `type_id` is 0: the sensor does not know what kind of machine it is. A replay does not know the machine and writes no device |
| `actor.process`, `actor.user.uid` | The process that the alert is about, by its pid, id and name, and its real user. In an alert about credentials (P1, P2 and P4) the user is the one from before the change: who it was |
| `evidences[0]` | What the rule saw of the process that the alert is about. Its `name` is `subject` |
| `evidences[0].process.*` | The process as it was at that instant: `pid`, `name`, `cmd_line`, `created_time`. `uid` is the `process.entity_id` of the other format. `cmd_line` is empty when the arguments are not known |
| `evidences[0].process.file.*` | The path that was executed, and its last part as the name. It follows the rules of `process.executable` in the other format, and is missing when that one is |
| `evidences[0].process.user.uid` | Its effective user. In an alert about credentials, the one after the change: who it became |
| `evidences[0].process.parent_process.*` | The process that created it, with its `path` |
| `evidences[0].process.ancestry` | The processes that it descends from, the nearest first, each with its `pid`, `uid`, `name` and `path`. The process itself is not in the list |
| `evidences[0].file.*` | The file of `file.*` in the other format: `path`, `name`, the inode as `uid` and the owner as `owner.uid`. In a finding about a refusal it is the file that was not let run. The name is empty when the path is not known, or when the process did not give a whole one |
| `evidences[0].src_endpoint.*`, `evidences[0].dst_endpoint.*` | The end of the connection on this machine, and the other one. It says nothing about which of them connected |
| `evidences[0].connection_info.*` | `direction_id` is 0, not known. `protocol_ver_id` is 4 or 6. `protocol_name` and `protocol_num` are `tcp` and 6, `udp` and 17, `sctp` and 132, or `mptcp` with no number |
| `evidences[0].container.*` | The container of the process: `uid`. In a pod of Kubernetes it also has `name`, the name that the pod gives the container, `pod_uuid`, the uid of the pod, and `orchestrator`, which is `kubernetes` |
| `evidences[1]` and after | One for each relay, with `relay` as its `name`: its `process`, with `pid`, `uid`, `name` and `path`, and the two ends of its connection |

### Under `unmapped`

What the schema has no attribute for. The names are the ones of the [fields of the sensor](#fields-of-the-sensor) above, without `shellwatch.` before them, and they hold the same.

| Attribute | What it holds |
| --- | --- |
| `unmapped.incident.*` | As `shellwatch.incident.*`. `change` tells apart what `activity_id` calls an update, `refused` among them, and `refusals` is how many executions were refused in the incident |
| `unmapped.reasons`, `unmapped.trigger`, `unmapped.stdio`, `unmapped.cgroup` | As in the other format |
| `unmapped.file`, `unmapped.image`, `unmapped.file_truncated`, `unmapped.args_truncated` | As in the other format |
| `unmapped.credentials`, `unmapped.program`, `unmapped.started_by_kernel` | As in the other format |
| `unmapped.refused` | As `shellwatch.refused`: what the process asked to run, the name of the file it led to, and whether it was refused by the file or by the program that asked |
| `unmapped.asked_by` | As `shellwatch.asked_by`: the program that asked for the execution of a file with no name |
| `unmapped.module`, `unmapped.bpf_program` | As in the other format: the module of an alert of K1, and the BPF program of one of K2. The file of the module is in `evidences[0].file` |
| `unmapped.account` | As in the other format: the change to a file of the accounts of an alert of A1. The file is in `evidences[0].file` |
| `unmapped.lineage_complete`, `unmapped.lineage_left_out`, `unmapped.relays_left_out` | As in the other format. The lineage itself is in `evidences[0].process.ancestry` |
| `unmapped.lineage` | Only the processes of the lineage whose program is on an overlay, each with its `entity_id` and its `layer_inode` |
| `unmapped.relays` | For each relay, in the order of the evidence: its `entity_id`, which is the `process.uid` of its evidence, whether the shell reads from it and writes to it, through which processes, and its `layer_inode` |
| `unmapped.lost` | How many events of each kind were lost |

Five more are fields of the schema in the other format, and have no attribute in this one:

| Attribute | What it holds |
| --- | --- |
| `unmapped.args` | `process.args`: the arguments one by one. `cmd_line` has them with a space between them |
| `unmapped.file_gid`, `unmapped.file_mode` | `file.gid` and `file.mode` of the file that the alert is about |
| `unmapped.orchestrator.namespace`, `unmapped.orchestrator.resource.name` | `orchestrator.namespace` and `orchestrator.resource.name`: the namespace and the name of the pod. The uid of the pod is in `evidences[0].container.pod_uuid`. A process of a pod that is in no container has no container to say it, and then it is here, in `unmapped.orchestrator.resource.id` |

Some fields of the other format have no place of their own here, because another attribute says the same: `shellwatch.severity` is `severity`, `process.args_count` is the length of `unmapped.args`, `network.type` is `protocol_ver_id`, and `process.real_user.id` is `actor.user.uid`, or `unmapped.credentials.new.uid.real` in an alert about credentials.

### Losses in OCSF

A loss is written as an [Application Error](https://schema.ocsf.io/1.10.0/classes/application_error): `class_uid` is 6008, `activity_id` is 1, `severity_id` is 3, and `unmapped.lost` has how many events of each kind were lost. Alert on that class as well.
