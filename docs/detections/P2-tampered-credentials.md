# P2: tampered-credentials

## Goal

Find a process whose credentials are not the last ones that the kernel installed on it: somebody wrote over them in kernel memory.

## ATT&CK

- [T1068](https://attack.mitre.org/techniques/T1068/), Exploitation for Privilege Escalation

## Strategy

The kernel never changes credentials that are in use. It installs new ones. So the sensor remembers what was last installed on each task and compares ([ADR 0013](../adr/0013-credentials-are-compared-with-the-last-ones-installed.md), [`tampered.go`](../../internal/app/detect/tampered.go)).

## Technical context

- A note in BPF task storage holds the ids, the five sets of capabilities, the user namespace and the address of the credential object. It is written when a task is created, at `commit_creds`, and when the sensor starts.
- The comparison is made when a task creates another, when an execution begins, when the task ends, and at the entry of `commit_creds`.
- A task has a pointer to who it is and one to who it acts as. An exploit that changes only the second leaves a process that `ps` and `/proc` show as an ordinary user. It is found all the same.
- Same object with other contents: a write to kernel memory, whatever the contents are.
- Another object: an installation was not seen. It is judged by the rules of [P1](P1-unearned-privilege.md), and raised only if they reject it.
- The note also keeps what the last execution prepared, so that a skipped hook does not turn a set-user-ID program into an alert ([ADR 0014](../adr/0014-every-hook-is-attached-twice-and-checked.md)).

## Blind spots

- It is found late. A process that writes over its credentials and then does nothing that is watched is reported when it ends.
- What a task had when the sensor started is trusted.
- The note is in kernel memory too. An attacker who knows about the sensor can write over it or detach the programs.
- A hook skipped at the end of a process is a comparison that is not made.
- Group ids and security modules do not make another object suspicious.

See [evasion.md](../evasion.md#the-unearned-privilege).

## False positives

No program is known that needs an exception. A kernel module that changes credentials on purpose would raise this alert. See [exceptions.md](../exceptions.md#exceptions-for-an-unearned-privilege). `TestManyProcessesAtOnceAreReportedOnceEach` checks that legitimate changes under load raise nothing.

## Validation

```console
$ make test                    # tampered_test.go
$ make test-vm KERNEL=6.12     # creds_kernel_test.go, skipped_kernel_test.go
$ make lab KERNEL=6.12         # the escalations and the benign suite
```

- Unit: `TestCredentialsWrittenOverAreAFindingWhateverChanged`, `TestReplacedCredentialsAreJudgedAsAnInstallationWouldBe`.
- Kernel: `TestAHookThatIsSkippedRaisesNothingAboutASetUserIDProgram`, `TestAMissedInstallationIsJudgedByWhatTheExecutionPrepared`, `TestManyProcessesAtOnceAreReportedOnceEach`.
- Escalations: [`overwrite-ids`](../../test/corpus/escalations/overwrite-ids.sh), [`overwrite-ids-and-start-nothing`](../../test/corpus/escalations/overwrite-ids-and-start-nothing.sh), [`replace-credentials`](../../test/corpus/escalations/replace-credentials.sh), [`act-as-root`](../../test/corpus/escalations/act-as-root.sh).

## Priority

Always `critical`. A critical alert is always written.

## Response

Something wrote to kernel memory. Treat the whole machine as under the control of the attacker, the sensor included. The alert can come long after the write, so what happened in between was not announced.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line, from outside this machine if they were forwarded.
2. Read `shellwatch.reasons` and `shellwatch.credentials`: `written_over` true means the same object was changed. `found` means nobody was seen installing them.
3. Identify the process: `process.pid`, `process.entity_id`, `process.start`, `process.executable`, `process.command_line`, `shellwatch.lineage`. `shellwatch.trigger` says what made the sensor look. The process may be gone.
4. Isolate the machine from the network, from outside it.
5. Do not conclude from `ps` or `/proc` that the process is harmless: they can show an ordinary user.
6. Do not reboot or clean yet. Capture memory first, then processes, open files and connections, then the disk.
7. Look for what the process did from `process.start` to now, on logs that left the machine.
8. Rebuild the machine from a source you trust, patch the kernel and change the credentials and keys that were on it.
