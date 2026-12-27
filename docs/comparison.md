# Next to other sensors

The [attack corpus](corpus.md) and the [benign suite](benign.md) of this repository, run next to Falco, Tracee and Tetragon. **Both were written for shellwatch, by its author.** That is an advantage no configuration takes away, so read this as what each design sees of one family of attacks, and not as which tool is better. The other three do a great deal that shellwatch does not.

Measured in December 2026 on kernel 6.12.123, in a virtual machine, once for each configuration. Privilege escalations were not compared. Since then shellwatch learned to tell a copy of a shell by its size, so `socat-renamed-shell` raises an alert today. It also got a detection for a program whose file has no name, and with it two techniques and three ordinary scenarios that these tables do not have; one of the scenarios, a program that runs a copy of itself from memory, is a `low` alert of shellwatch until it has an exception. The tables are left as they were measured, for all the tools at the same time.

## Who was measured, and how

| | Version | What it was given |
| --- | --- | --- |
| shellwatch | This repository, after 0.6.0 | No exceptions |
| Falco | 0.45.2, rules 5.2.0 | As it ships |
| Falco, all rules | The same | Every rule that the project publishes, also the incubating, sandbox and disabled ones, and its rule about shells on a connection without the condition that keeps it to containers |
| Tracee | 0.24.1, from its official image | As it ships, which is with all of its signatures |
| Tetragon | 1.8.0 | As it ships: it records programs and gives no verdict |
| Tetragon, example policies | The same | Four example policies of the project about sockets |

"Falco, all rules" is nobody's deployment: it shows what its rules can see at most. Tetragon is made for policies that its operator writes, and none was written here, so its columns say nothing about what it could do.

## The result

With every shell inside a container, where 55 of the 56 techniques work:

| | Techniques with an alert | Ordinary scenarios with an alert, of 18 |
| --- | --- | --- |
| shellwatch | 49 | 8, and [none once it has exceptions](benign.md) for sshd and the inetd service |
| Falco | 42 | **1** |
| Falco, all rules | **54** | 16 |
| Tracee | 41 | 9 |
| Tetragon | 0, all recorded | 0, all recorded |
| Tetragon, example policies | 0, an event about every one | 0, an event about 17 |

With the shells on the machine itself, where 51 work: shellwatch 45, Falco 1, Falco with all rules 50, Tracee 38. The rule of Falco about shells on a connection is for containers only.

It was run once more on the servers of GitHub, on kernel 7.0.0 of Azure, where one more technique works in a container and four more on the machine. The order is the same, and shellwatch misses the same six:

| | Techniques in a container, of 56 | Ordinary scenarios in a container, of 20 | Techniques on the machine, of 55 | Ordinary scenarios on the machine, of 18 |
| --- | --- | --- | --- | --- |
| shellwatch | 50 | 9 | 49 | 9 |
| Falco | 43 | 1 | 1 | 0 |
| Falco, all rules | 55 | 18 | 54 | 16 |
| Tracee | 42 | 9 | 41 | 9 |
| Tetragon | 0, all recorded | 0, all recorded | 0, all recorded | 0, all recorded |

Tetragon with the example policies is not in that table: both of its runs stopped reporting partway through the ordinary scenarios, and why was not looked into.

What it comes to:

- **Falco as it ships is the quietest.** It gave one alert in ordinary use, and shellwatch gave eight before anybody wrote an exception. Seven of those eight are about ssh.
- **shellwatch finds shells that are driven through another program**, such as `nc` with a named pipe, `socat` with a terminal or a `python` relay. There the shell never holds the connection. As they ship, the others gave an alert for one of those (Falco, `ncat -e`).
- **With all of its rules Falco misses one technique**, and alerts about 16 of the 18 ordinary scenarios. Many of its detections are then about something general, like a program of the system that uses the network.
- **shellwatch misses six**, and each of them is found by at least one of the others.

## Where they differ

`alert` is any alert about the technique, by any rule. `event` is a match of a policy that gives no verdict, and `log` a plain record. The other 39 techniques have an alert from shellwatch, both configurations of Falco and Tracee.

| Technique | shellwatch | Falco | Falco, all rules | Tracee | Tetragon | Tetragon, example policies |
| --- | --- | --- | --- | --- | --- | --- |
| `bash-builtins-only` | - | alert | alert | alert | log | event |
| `gawk-inet` | - | - | - | alert | log | event |
| `nc-mkfifo` | alert | - | alert | - | log | event |
| `ncat-exec` | alert | alert | alert | - | log | event |
| `ncat-udp-mkfifo` | alert | - | alert | - | log | event |
| `node-pipe` | alert | - | alert | - | log | event |
| `python-fcntl-dupfd` | alert | - | alert | - | log | event |
| `python-pty-relay` | alert | - | alert | - | log | event |
| `ruby-popen` | - | - | alert | - | log | event |
| `socat-double-relay` | - | - | alert | - | log | event |
| `socat-exec` | alert | - | alert | - | log | event |
| `socat-pty` | alert | - | alert | - | log | event |
| `socat-renamed-shell` | - | alert | alert | - | log | event |
| `socat-sh-loop` | - | - | alert | - | log | event |
| `socat-symlinked-shell` | alert | - | alert | - | log | event |
| `telnet-fifo` | alert | - | alert | - | log | event |

`bash-builtins-only` shows the difference between the designs. Falco and Tracee look at the moment a descriptor is copied. shellwatch looks at the state of a process when it is created or runs a program, so it does not see a bash that moves the connection over its own input and starts nothing.

What each tool said about each case, with the name of the rule, is in [`test/corpus/compare/results`](../test/corpus/compare/results).

## What was done to be fair

- **Both ends use addresses that look like the internet** (203.0.113.10 and 2001:db8::10). Rules commonly leave out the loopback and private networks, and Falco would have been blind for a reason that is not its own.
- **Any alert counts**, whichever rule gave it and whatever it says.
- **What a tool says with no attack running is not counted**, for or against it. It is in the results as noise.
- **A tool is only measured once it has reported a test event**, and it is given time to catch up after each case.
- **The archive of Tracee was not used.** The signatures in it do not load in the program next to them, and it would have scored zero.

## What it does not say

- One run each. In a run that was thrown away, Falco missed `systemd-socket-activate`, and it found it in this one.
- Nothing about cost, or about what happens under load. Tracee does not say whether it lost events.
- Every shell was kept alive for three seconds after it answered.
- The scenarios were run on the machine and not in a container, except for the one that uses one. `ansible-command` was not run, and `docker-build` could not work in this machine.

## Running it again

```console
$ test/corpus/compare/fetch.sh                      # the tools, at fixed versions and sums
$ make compare TOOL=falco CONFIG=default            # on the virtual machine
$ make lab-image
$ make compare-container TOOL=falco CONFIG=closest  # inside containers
```

`TOOL` is `shellwatch`, `falco`, `tracee` or `tetragon`. The configurations are in [`test/corpus/compare`](../test/corpus/compare), with where each part came from.
