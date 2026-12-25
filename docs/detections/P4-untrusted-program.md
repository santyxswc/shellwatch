# P4: untrusted-program

## Goal

Find a program that gives root to whoever runs it and that only root should control, but does not: a planted copy of a shell with the set-user-ID bit, or a file made by a bug such as those of OverlayFS.

## ATT&CK

- [T1548.001](https://attack.mitre.org/techniques/T1548/001/), Abuse Elevation Control Mechanism: Setuid and Setgid
- [T1068](https://attack.mitre.org/techniques/T1068/), Exploitation for Privilege Escalation

## Strategy

The change of credentials is one that the kernel allows. So check who controls the program and the directory it is in, at the moment it gives root ([ADR 0016](../adr/0016-a-program-that-gives-root-must-be-under-the-control-of-root.md), [`untrusted.go`](../../internal/app/detect/untrusted.go)).

## Technical context

- Checked when an execution installs credentials (`commit_creds`, with what `security_bprm_creds_from_file` noted).
- It fires when a user id becomes 0, or when the execution gives a capability that leads to root: `cap_chown`, `cap_dac_override`, `cap_dac_read_search`, `cap_fowner`, `cap_setgid`, `cap_setuid`, `cap_sys_module`, `cap_sys_rawio`, `cap_sys_ptrace`, `cap_sys_admin`, `cap_mknod`, `cap_setfcap`.
- The kernel side reads owner, group and mode of the program and of its directory, and the path.
- A directory that a group can write is not reported.
- On a mount that maps ids, a set-user-ID program that runs as root takes its owner on disk as root.
- It is checked whatever P1 says, so an exception for one does not hide the other.

## Blind spots

- A copy planted in `/usr/bin` or another directory of root.
- A directory of root made inside one of a user: only the nearest is looked at.
- A capability that opens one door only, such as `cap_net_raw`, on purpose.
- A set-user-ID bit of a user other than root.
- A process that already had the privilege.
- An execution whose program is unknown.

See [evasion.md](../evasion.md#the-untrusted-program).

## False positives

A program that somebody built in their home and gave to root by hand. It raises `high`. An [exception](../exceptions.md#exceptions-for-an-untrusted-program) works only for this case. A `critical` finding cannot be excepted: give the program to root and move it to a directory of root instead. Installed programs raise nothing.

## Validation

```console
$ make test                    # untrusted_test.go
$ make test-vm KERNEL=6.12     # programs_kernel_test.go, creds_kernel_test.go
$ make lab KERNEL=6.12         # the escalations and the benign suite
```

- Unit: `TestWhichProgramsThatGiveRootAreUntrusted`, `TestOnlyTheCapabilitiesThatLeadToRootMakeAProgramMatter`, `TestWhatP4DoesNotLookAt`.
- Kernel: `TestAProgramThatGivesRootMustBeUnderTheControlOfRoot`, `TestASetUserIDProgramOnAMountThatMapsIDsIsReportedWithTheUserItRunsAs`.
- Escalations: [`run-planted-program`](../../test/corpus/escalations/run-planted-program.sh) (`high`), [`run-capable-program`](../../test/corpus/escalations/run-capable-program.sh) (`critical`).
- Benign: [`root-by-the-rules`](../../test/corpus/benign/root-by-the-rules.sh).

## Priority

- `critical`: the program belongs to someone other than root, or someone else can write it.
- `high`: the program is as it should be, but its directory belongs to someone else or everyone can write there.

Both are always written.

## Response

Whoever ran the program has root or a capability that leads to it. Root can change the machine, its logs and the sensor.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line, from outside this machine if they were forwarded.
2. Read `file.path` (also in `shellwatch.program`), `file.inode`, `file.uid`, `file.gid`, `file.mode` and `shellwatch.reasons`.
3. Read who ran it: `user.id`, `process.pid`, `process.entity_id`, `process.command_line`, `shellwatch.lineage`, `container.id`. `shellwatch.credentials.gained` lists new capabilities.
4. Copy the program and record its owner, mode, times and hash, and those of its directory. Do not remove or change it yet. Do not run it.
5. If it is a program somebody built on purpose, give it to root, move it to a directory of root and stop here.
6. If not, isolate the machine from the network, from outside it, and capture memory, processes and connections before you kill anything.
7. Find how the file got there: a root compromise in the past (a backdoor) or a kernel bug used by an ordinary user. The sensor does not look at what happened before it started.
8. Then remove the file, search for other copies, and patch. If root was reached, rebuild the machine and change the credentials and keys.
