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

## Response

An attacker who is root can change the machine and stop or deceive the sensor. Trust what already left the machine more than what you read on it.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line. Keep the copy on another machine.
2. Read `rule.id`, `shellwatch.severity`, `shellwatch.reasons` and `shellwatch.stdio`.
3. Identify the process: `process.pid`, `process.entity_id`, `process.executable`, `shellwatch.image`, `process.command_line`, `process.user.id`, `container.id`. Names and arguments are chosen by whoever started it.
4. Follow `shellwatch.lineage` to find the service or session it came from. `shellwatch.lineage_complete` and `shellwatch.lineage_left_out` say whether you see all of it.
5. Look at `destination.*` and `source.*`. They do not say which side connected. They are absent when the socket had no remote end.
6. Decide whether it is expected. If it is, write an exception and stop here.
7. If not, before you kill anything, record the running process, its children, its open files and its connections, and the memory if you can.
8. Isolate the machine or the container from the network, from outside it where possible. Keep it running, and keep the container and its image.
9. Then stop the processes, and find how the attacker got to run code in the service named by the lineage.
10. Look for later alerts of P1 to P5 in the same incident. If there is one, treat the machine as taken.
