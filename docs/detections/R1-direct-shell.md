# R1: direct-shell

## Goal

Find a program that takes its commands from the network or sends its output there: the reverse shell and the bind shell.

## ATT&CK

- [T1059.004](https://attack.mitre.org/techniques/T1059/004/), Command and Scripting Interpreter: Unix Shell

## Strategy

Read descriptors 0, 1 and 2 of a process and look for a socket of an internet family (`AF_INET` or `AF_INET6`) that is not listening. How the socket got there is not looked at. The name of the program never decides whether there is an alert: it only adds a level ([ADR 0007](../adr/0007-direct-shell-is-a-state-of-the-standard-descriptors.md), [`directshell.go`](../../internal/app/detect/directshell.go)).

## Technical context

- Checked when a process is created (`sched_process_fork`), when it runs a program (`sched_process_exec`), and for every process that exists when the sensor starts (a BPF iterator over the tasks).
- The fork and exec hooks are attached twice, and what both copies miss is counted as lost ([ADR 0014](../adr/0014-every-hook-is-attached-twice-and-checked.md)).
- A socket that is not connected counts: it can be connected a moment later.
- These do not count: listening sockets, `AF_UNIX` sockets, a datagram socket on a loopback address with no remote end, and kernel threads.
- The name of the program is that of the file that runs, so a symbolic link does not hide a shell. BusyBox is judged by the program it was asked to be.
- What the process starts joins the same incident, so one session is one alert that may escalate ([ADR 0008](../adr/0008-one-alert-per-incident.md)).

## Blind spots

- A shell that holds pipes, a pseudo-terminal or a local socket while another process carries the bytes. That is [R2](R2-relayed-shell.md).
- A process that puts the socket on its descriptors and then neither creates a process nor runs a program. Nothing is raised until it does.
- An implant that reads commands from a socket of its own and runs each one apart.
- The end of the alerts when the attacker is root: the sensor can be stopped.

The measured list is in [evasion.md](../evasion.md#the-direct-shell).

## False positives

- Services that are given the accepted connection by design: inetd `nowait` and systemd units with `Accept=yes` and `StandardInput=socket`.
- `sshd-session` and `sshd-auth`, below `sshd`.
- A health check in bash that uses `/dev/tcp`, where `grep` reads the answer from the socket. It is `medium`.
- Some shells carry out `program <&3 >&3` in a way that leaves, for an instant, a copy of the shell holding the connection. The alert then names the shell and is one level higher than the program alone would get.
- A test or a build that starts an sshd in a container.

See the [benign suite](../benign.md). Silence a legitimate case with a narrow [exception](../exceptions.md): the executable, and what it descends from or its control group. In a container, name the [file of the layer](../exceptions.md#programs-inside-containers).

## Validation

```console
$ make test                    # directshell_test.go
$ make test-vm KERNEL=6.12     # detect_kernel_test.go
$ make lab KERNEL=6.12         # the attack corpus and the benign suite
```

- Unit: `TestSeverityFollowsWhichDescriptorsAreTheNetwork`, `TestOnlyInternetSocketsThatDoNotListenAreConduits`, `TestAnInterpreterThatReadsTheNetworkIsOneStepWorse`.
- Kernel: `TestProgramStartedOnAConnectionRaisesAnAlert`, `TestSocketsThatCarryNoCommandsRaiseNothing`, `TestProcessAlreadyRunningOnAConnectionIsFoundAtStartup`.
- Corpus: [`bash-dev-tcp`](../../test/corpus/shells/bash-dev-tcp.sh), [`python-bind`](../../test/corpus/shells/python-bind.sh), [`renamed-shell`](../../test/corpus/shells/renamed-shell.sh). Every script with `rule: R1` in [the table](../corpus.md#the-techniques) is run.
- Benign: [`inetd-echo`](../../test/corpus/benign/inetd-echo.sh), [`bash-health-check`](../../test/corpus/benign/bash-health-check.sh), [`ssh-command`](../../test/corpus/benign/ssh-command.sh).
- [`test/replays/direct-shell.jsonl`](../../test/replays/direct-shell.jsonl) is a recording for `shellwatch replay`.

## Priority

| Descriptors on the network | Other program | Named like a shell or interpreter |
| --- | --- | --- |
| Input, and output or error | high | critical |
| Input only | medium | high |
| Output or error only | low | low |

`low` and `medium` alerts that say exactly the same are written three times and then only counted ([alerts.md](../alerts.md#the-same-alert-again)).

## Refusing the shell

`shellwatch run -block` makes the kernel refuse the execution that this detection calls critical, before the program runs. It is off by default. The reasons and the limits are in [ADR 0023](../adr/0023-a-shell-on-a-connection-can-be-refused-before-it-runs.md).

An execution is refused when the standard input of the process and its standard output or error are a connection, as the table above counts them, and:

- the file is named like a shell or a script interpreter, or
- the process is a copy of a shell that already had the connection, which is how a shell that was given a connection runs each command.

The process that asked gets `EPERM` and goes on. Nothing is killed.

**It can refuse a script that is not an attack.** A script that gives one program a connection as its input and output, `program <&3 >&3`, is refused when the shell that reads it is dash, which is the `sh` of Debian and Ubuntu, mksh or ksh. Those shells take the connection themselves for a moment and create the copy that way, and this detection calls that creation `critical`, with or without `-block`. bash and zsh do not, except for a group of commands, `{ program; } <&3 >&3`. The script gets the status 126 and goes on to its next line, and the alert says which program was refused. To let it run, write an [exception](../exceptions.md) for this detection that names the program, or write the line as `(program <&3 >&3)`. The exception stops the refusal and not the alert about the copy of the shell. The table of shells is in [ADR 0023](../adr/0023-a-shell-on-a-connection-can-be-refused-before-it-runs.md#a-script-that-gives-one-program-a-connection).

What it needs:

- A kernel built with `CONFIG_BPF_LSM`, and `bpf` in `/sys/kernel/security/lsm`. Where it is missing, add `bpf` to the `lsm=` parameter of the kernel, after what is already in that file, and start the machine again. `shellwatch doctor` says whether it is there.
- Without it the sensor does not start with `-block`, and says why. It never goes on without refusing.

What it does to the alerts:

- A refusal is an alert of this detection, `critical`, with the reason "the execution was refused" and what was refused: `refused="/bin/sh" because=file` in the text output, `event.type` `denied` and `shellwatch.refused` with `-output ecs`, and `disposition_id` 2, `Blocked`, and `unmapped.refused` with `-output ocsf`. [alerts.md](../alerts.md) has the fields.
- The process of the alert is the one that asked. It is still running.
- The first refusal of an incident is told, and the rest are counted in `shellwatch.incident.refusals`. A shell that was given a connection runs each command in a copy of itself, and each copy is an incident: the refusal is told for the first copy and counted for the others. The sensor says how many there were in all when it ends, and in its [metrics](../alerts.md#how-the-sensor-is-doing).

What it does not refuse:

- Anything that the table above does not call critical: a program that is not a shell, a shell that only reads, a copy of the shell under another name.
- A program that an [exception](../exceptions.md) for this detection names, **wherever it runs**. The kernel side knows the program and not the place. The alert is still raised where the exception does not cover it. So an exception that names a shell, as one for a script started by inetd does, turns the refusal off for that shell on the whole machine. The sensor warns about it when it starts.
- BusyBox, and a shell that was already running on the connection. They are reported.
- The [relayed shell](R2-relayed-shell.md).

The measured list is in [evasion.md](../evasion.md#refusing-the-shell).

Tests: `block_kernel_test.go` with `make test-vm`, on the six kernels. Unit: `refused_test.go`. `SHELLWATCH_LAB_BLOCK=1 make lab KERNEL=6.12` runs the attack corpus and the benign suite with the sensor refusing: 31 of the 32 critical techniques that run there give no shell, and no benign scenario is refused.

## Response

An attacker who is root can change the machine and stop or deceive the sensor. Trust what already left the machine more than what you read on it.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line. Keep the copy on another machine.
2. Read `rule.id`, `shellwatch.severity`, `shellwatch.reasons` and `shellwatch.stdio`.
3. Identify the process: `process.pid`, `process.entity_id`, `process.executable`, `shellwatch.image`, `process.command_line`, `process.user.id`, `container.id`. Names and arguments are chosen by whoever started it.
4. Follow `shellwatch.lineage` to find the service or session it came from. `shellwatch.lineage_complete` and `shellwatch.lineage_left_out` say whether you see all of it.
5. Look at `destination.*` and `source.*`. They do not say which side connected. They are absent when the socket had no remote end.
6. Decide whether it is expected. If it is, write an exception and stop here. If the alert says that the execution was refused, the shell did not run, and the process that asked for it did: go on with that one.
7. If not, before you kill anything, record the running process, its children, its open files and its connections, and the memory if you can.
8. Isolate the machine or the container from the network, from outside it where possible. Keep it running, and keep the container and its image.
9. Then stop the processes, and find how the attacker got to run code in the service named by the lineage.
10. Look for later alerts of P1 to P5 in the same incident. If there is one, treat the machine as taken.
