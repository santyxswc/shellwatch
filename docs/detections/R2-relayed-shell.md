# R2: relayed-shell

## Goal

Find a remote shell that never holds the connection: another process carries the bytes, as with `mkfifo` and `nc`, `ncat -e` or `socat` with a pseudo-terminal.

## ATT&CK

- [T1059.004](https://attack.mitre.org/techniques/T1059/004/), Command and Scripting Interpreter: Unix Shell

## Strategy

Ask the kernel who holds the other end of what a shell reads and of what it writes. Alert when both sides lead to a process with a network connection. Nothing that goes through is read, so encryption changes nothing ([ADR 0011](../adr/0011-a-relayed-shell-is-a-shell-whose-two-sides-lead-to-a-connection.md), [`relayedshell.go`](../../internal/app/detect/relayedshell.go), [`inquiry.go`](../../internal/app/detect/inquiry.go)).

## Technical context

A process is asked about when all three hold, at exec or when the sensor starts:

- It is named like a shell or a script interpreter, or its file has the size of one that root installed and that ran here before ([ADR 0022](../adr/0022-a-copy-of-a-shell-is-told-by-its-size.md)).
- Its arguments say it takes what it runs from standard input: no `-c` command, no script.
- Its standard input, and its output or error, are a pipe or FIFO, an `AF_UNIX` socket or the terminal side of a pseudo-terminal.

The answer comes from a BPF iterator over the open files of every process, and is an event of the stream ([ADR 0010](../adr/0010-the-other-end-of-a-file-is-asked-for.md)). It is true at some instant after it was asked. For a pipe, one more step is followed, so that a `cat` that only passes data on does not hide the relay.

Looks happen at once, 300 ms later, 2 s after that, and then about once a minute. A shell that creates a process is looked at sooner.

The alert is about the shell. The relays are named and are not members of the incident.

## Blind spots

- A copy of the shell under another name with a byte added, or a shell that this machine has not run.
- A shell given a program with `-c` that reads the commands itself.
- Two relays in a row joined by a socket of the machine.
- A shell that lives a few hundred milliseconds, or whose sender closed the stream before the first look.
- A relay that connects late to a shell that starts no process: found up to a minute and a half late.
- A shell given up because the list of suspects was full.

The measured list is in [evasion.md](../evasion.md#the-relayed-shell).

## False positives

- A login over ssh: `sshd-session` holds the connection and drives the shell.
- A web terminal, an agent that pipes each job into a shell, and a remote-management tool.
- A download piped into a shell whose output a job runner collects (`medium`).

A terminal multiplexer, `docker exec` and `curl ... | sh | tee` are quiet in the [benign suite](../benign.md). An [exception for R2](../exceptions.md#exceptions-for-a-relayed-shell) names the relay, not the shell.

## Validation

```console
$ make test                    # relayedshell_test.go, inquiry_test.go
$ make test-vm KERNEL=6.12     # relay_kernel_test.go, holders_kernel_test.go
$ make lab KERNEL=6.12         # the attack corpus and the benign suite
```

- Unit: `TestHowARelayedShellIsJudged`, `TestBothSidesMustLeadToTheNetwork`, `TestWhichCommandLinesReadTheirProgramFromStandardInput`, `TestAnExceptedRelayRaisesNothing`.
- Kernel: `TestShellOnPipesHeldByAProcessWithAConnectionRaisesAnAlert`, `TestShellThatOnlyReadsFromAProcessWithAConnectionRaisesNothing`.
- Must alert: [`nc-mkfifo`](../../test/corpus/shells/nc-mkfifo.sh), [`socat-pty`](../../test/corpus/shells/socat-pty.sh), [`ncat-exec`](../../test/corpus/shells/ncat-exec.sh), [`socat-renamed-shell`](../../test/corpus/shells/socat-renamed-shell.sh).
- Known misses: [`socat-sh-loop`](../../test/corpus/shells/socat-sh-loop.sh), [`socat-double-relay`](../../test/corpus/shells/socat-double-relay.sh).
- Benign: [`ssh-login-shell`](../../test/corpus/benign/ssh-login-shell.sh), [`ssh-script-stdin`](../../test/corpus/benign/ssh-script-stdin.sh), [`curl-pipe-sh`](../../test/corpus/benign/curl-pipe-sh.sh).

## Priority

- `high`: one process is at the other end of both sides. This is the whole shape of a remote shell.
- `medium`: the two sides lead to two different processes.

`medium` alerts that say exactly the same are written three times and then only counted ([alerts.md](../alerts.md#the-same-alert-again)).

## Response

An attacker who is root can change the machine and stop or deceive the sensor. Trust what already left the machine more than what you read on it.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line. Keep the copy on another machine.
2. Read `shellwatch.reasons` and `shellwatch.stdio`.
3. For each entry of `shellwatch.relays` note `pid`, `entity_id`, `name`, `executable`, `input`, `output`, `source` and `destination`. `input_via_entity_id` and `output_via_entity_id` name a process in between. `shellwatch.relays_left_out` says if some are missing.
4. Identify the shell: `process.pid`, `process.entity_id`, `process.command_line`, `process.user.id`, `shellwatch.lineage`, `container.id`.
5. Decide whether the relay is expected to drive a shell. Check the file that runs, not only its name.
6. If it is not, before you kill anything, record the shell, the relays and any process in between: open files, pipes, connections, and memory if you can. Killing one end breaks the chain you need to see.
7. Copy the relay program if it is not one that the system installed.
8. Isolate the machine or the container from the network, from outside it where possible. Keep it running.
9. Then stop the shell and the relays. Find what started them through `shellwatch.lineage` of the shell, and how the relay is started again (service, cron job or similar).
10. Treat a later alert of P1 to P5 in the same incident as a machine that is taken. An `incident-located` action means the remote address became known: read it.
