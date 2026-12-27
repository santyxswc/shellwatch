# The attack corpus

A detection is worth what it was tried against. The corpus is that: ways of getting a shell over the network, one per script, taken from what attackers actually use ([revshells.com](https://www.revshells.com/), [GTFOBins](https://gtfobins.github.io/), MITRE ATT&CK) and from the list of ways around a sensor like this one. Every script says in its header what the sensor is expected to answer, and the lab runs all of them against the real sensor and checks it.

A technique the sensor misses belongs here as much as one it catches. It is written down with the verdict `none` and the reason, so that what is missed is measured, and stays measured when the code changes. [evasion.md](evasion.md) reads the results from the side of the attacker. Ways of taking privileges are a corpus of their own, in [escalations.md](escalations.md). So are the ways of putting code into the kernel, in [loads.md](loads.md), and the ways of changing the files of the accounts, in [accounts.md](accounts.md).

## Running it

```console
$ make lab                 # in a virtual machine, kernel 6.12
$ make lab KERNEL=5.15     # or any kernel of the matrix
```

The lab starts the sensor wired as the command wires it, and for each script:

1. plays the other end. It listens for the shell, or connects to it if the technique is a bind shell.
2. asks the shell a question: a sum of two random numbers. The answer is not in the question, so a terminal that echoes the command back is not taken for a shell that ran it. **A technique that does not give a working shell fails the run**: a verdict about a shell that never worked says nothing.
3. keeps the shell alive until the sensor has said what the script expects, for three seconds at most. A shell that holds the connection is seen the instant it starts; one that is relayed is seen when the kernel answers who holds its other end, and no intrusion lasts the few milliseconds the question takes.
4. waits until the sensor has seen everything the technique did, and collects the alerts about a process on that connection, about a shell relayed by one, or below the script. An alert about a file with no name also counts when it is about a process in the container of the technique.
5. compares what was raised, its highest severity and the detection that raised it with what the script declares.

A script whose program is not installed is reported as not run, and so is one that finds out that the kernel does not allow the technique.

In CI the [Lab workflow](../.github/workflows/lab.yml) runs the corpus in three places, every week and on every change to what decides a verdict:

- in a virtual machine on each kernel of the matrix: 5.15, 6.1, 6.6, 6.12, 6.18 and 7.3;
- on the kernel of the runner;
- with every technique inside a container of [a fixed image](../test/corpus/Dockerfile) while the sensor watches from the host, which is how it is deployed.

## The techniques

The table is written from the headers of the scripts, and a test fails if it is not what they say.

<!-- corpus:begin -->
| Technique | What it does | Taken from | Reached by | Expected |
| --- | --- | --- | --- | --- |
| [`bash-builtins-only`](../test/corpus/shells/bash-builtins-only.sh) | Bash moves the connection over its own descriptors and runs only its own built-in commands: no process is created or replaced after that. | docs/evasion.md, a process that starts nothing | connecting out, TCP | none (nothing is started) |
| [`bash-builtins-then-command`](../test/corpus/shells/bash-builtins-then-command.sh) | The same bash, until it is asked for a command that is a program. | docs/evasion.md, the same process once it starts a program | connecting out, TCP | alert, critical, by R1 |
| [`bash-detached`](../test/corpus/shells/bash-detached.sh) | The bash shell started in a new session, in the background, immune to hangups, by a parent that exits. | revshells.com, Bash -i, with the usual way of leaving it running | connecting out, TCP | alert, critical, by R1 |
| [`bash-dev-tcp`](../test/corpus/shells/bash-dev-tcp.sh) | An interactive bash with a TCP connection as its three standard descriptors. | revshells.com, Bash -i | connecting out, TCP | alert, critical, by R1 |
| [`bash-dev-udp`](../test/corpus/shells/bash-dev-udp.sh) | An interactive sh on a UDP socket. | revshells.com, Bash udp | sending out, UDP | alert, critical, by R1 |
| [`bash-fd-196`](../test/corpus/shells/bash-fd-196.sh) | Bash opens the connection as descriptor 196 and starts sh on it. | revshells.com, Bash 196 | connecting out, TCP | alert, critical, by R1 |
| [`bash-fd-5`](../test/corpus/shells/bash-fd-5.sh) | Sh started with the connection opened as descriptor 5 and copied over 0, 1 and 2. | revshells.com, Bash 5 | connecting out, TCP | alert, critical, by R1 |
| [`bash-read-line`](../test/corpus/shells/bash-read-line.sh) | Bash reads lines from the connection through cat and runs each one with its output on the connection. | revshells.com, Bash read line | connecting out, TCP | alert, medium, by R1 |
| [`busybox-nc-e`](../test/corpus/shells/busybox-nc-e.sh) | The netcat of BusyBox connects and becomes the shell of the system on the connection. | revshells.com, BusyBox nc -e | connecting out, TCP | alert, critical, by R1 |
| [`busybox-sh`](../test/corpus/shells/busybox-sh.sh) | Python connects and becomes the shell that BusyBox carries inside, which is the shell of small systems; the process is named busybox. | revshells.com, Python #1, with the shell of BusyBox | connecting out, TCP | alert, critical, by R1 |
| [`c-bind`](../test/corpus/shells/c-bind.sh) | A small compiled program listens, accepts one connection and becomes sh on it. | the classic C bind shell | listening, TCP | alert, critical, by R1 |
| [`c-dup2-execve`](../test/corpus/shells/c-dup2-execve.sh) | A small compiled program connects, copies the connection over its standard descriptors and becomes sh. | the classic C reverse shell, revshells.com, C | connecting out, TCP | alert, critical, by R1 |
| [`c-int80`](../test/corpus/shells/c-int80.sh) | A 32-bit program with no C library makes every system call through the old int 0x80 gate: socket, connect, dup2 and execve of sh. | a way around sensors that hook the 64-bit system call entry points | connecting out, TCP | alert, critical, by R1 |
| [`fake-argv0`](../test/corpus/shells/fake-argv0.sh) | The bash shell started under the name of a kernel thread in its arguments: what a program says it is called decides nothing. | masquerading (ATT&CK T1036.004) applied to the bash shell | connecting out, TCP | alert, critical, by R1 |
| [`gawk-inet`](../test/corpus/shells/gawk-inet.sh) | Gawk reads lines from its own network file, runs each one as a coprocess and sends back what it printed. | revshells.com, Awk | connecting out, TCP | none (no shell) |
| [`gdb-python`](../test/corpus/shells/gdb-python.sh) | The python inside gdb connects and starts sh on the connection. | GTFOBins, gdb, reverse shell | connecting out, TCP | alert, critical, by R1 |
| [`ld-so-loader`](../test/corpus/shells/ld-so-loader.sh) | Python puts the connection on its descriptors and runs the dynamic loader, which loads sh: the program that is executed is the loader and not a shell. | indirect execution through ld.so (ATT&CK T1218), applied to the python shell | connecting out, TCP | alert, high, by R1 |
| [`listening-then-connected`](../test/corpus/shells/listening-then-connected.sh) | A shell is started on a socket that is listening, which is not a signal, and its parent then turns that same socket into a connection; the shell is caught at the first program it runs. Not every kernel lets the socket be connected. | docs/evasion.md, a way around the exclusion of listening sockets | connecting out, TCP | alert, critical, by R1 |
| [`memfd-implant`](../test/corpus/shells/memfd-implant.sh) | A small compiled program that reads commands from a socket of its own is put in an anonymous file in memory and run from there, and what was compiled is removed: no shell has the connection and no file of the program is left. | fileless execution with memfd_create (ATT&CK T1620), applied to an implant | connecting out, TCP | alert, high, by X1 |
| [`nc-mkfifo`](../test/corpus/shells/nc-mkfifo.sh) | Sh reads a named pipe and writes to nc, which carries the bytes to and from the connection. | revshells.com, nc mkfifo | connecting out, TCP | alert, high, by R2 |
| [`ncat-exec`](../test/corpus/shells/ncat-exec.sh) | Ncat starts sh on pipes and carries the bytes itself. | revshells.com, ncat -e | connecting out, TCP | alert, high, by R2 |
| [`ncat-udp-mkfifo`](../test/corpus/shells/ncat-udp-mkfifo.sh) | Sh reads a named pipe and writes to ncat, which carries the bytes to and from a UDP socket. | revshells.com, ncat udp | sending out, UDP | alert, high, by R2 |
| [`node-pipe`](../test/corpus/shells/node-pipe.sh) | Node starts sh on pipes and copies between them and the connection. | revshells.com, node.js #2 | connecting out, TCP | alert, high, by R2 |
| [`node-stdio-socket`](../test/corpus/shells/node-stdio-socket.sh) | Node starts sh and hands it the connection itself as its standard descriptors. | revshells.com, node.js, with the socket given to the child instead of piped | connecting out, TCP | alert, critical, by R1 |
| [`perl-bind`](../test/corpus/shells/perl-bind.sh) | Perl listens, accepts one connection and becomes sh on it. | revshells.com, Perl Bind | listening, TCP | alert, critical, by R1 |
| [`perl-io-system`](../test/corpus/shells/perl-io-system.sh) | A perl that left its parent reads lines from the connection and runs each with system, which inherits the connection. | revshells.com, Perl no sh | connecting out, TCP | alert, critical, by R1 |
| [`perl-socket-exec`](../test/corpus/shells/perl-socket-exec.sh) | Perl connects, reopens its standard descriptors on the connection and becomes sh. | revshells.com, Perl | connecting out, TCP | alert, critical, by R1 |
| [`php-exec-fd3`](../test/corpus/shells/php-exec-fd3.sh) | Php connects and runs sh with its descriptors redirected to descriptor 3, where the connection is expected to be. | revshells.com, PHP exec | connecting out, TCP | alert, critical, by R1 |
| [`php-proc-open`](../test/corpus/shells/php-proc-open.sh) | Php starts sh with the connection given as the three standard descriptors of the child. | revshells.com, PHP proc_open | connecting out, TCP | alert, critical, by R1 |
| [`proc-self-exe`](../test/corpus/shells/proc-self-exe.sh) | Bash opens the connection and executes itself again through /proc/self/exe with the connection on its descriptors, so the kernel names the process exe and not after a shell; the file that runs is still called bash. | docs/evasion.md, the name of a process | connecting out, TCP | alert, critical, by R1 |
| [`python-bind`](../test/corpus/shells/python-bind.sh) | Python listens, accepts one connection and starts sh on it. | revshells.com, Python3 Bind | listening, TCP | alert, critical, by R1 |
| [`python-exec`](../test/corpus/shells/python-exec.sh) | Python copies the connection over its own descriptors and becomes sh, with no new process. | GTFOBins, python, reverse shell | connecting out, TCP | alert, critical, by R1 |
| [`python-fcntl-dupfd`](../test/corpus/shells/python-fcntl-dupfd.sh) | Python puts the connection on its standard descriptors with fcntl and F_DUPFD, never calling dup2 or dup3, and becomes sh. | a way around sensors that watch dup2 and dup3, applied to the python shell | connecting out, TCP | alert, critical, by R1 |
| [`python-ipv6`](../test/corpus/shells/python-ipv6.sh) | The python shell over IPv6. | revshells.com, Python3 #2, with an IPv6 socket | connecting out, TCP over IPv6 | alert, critical, by R1 |
| [`python-memfd`](../test/corpus/shells/python-memfd.sh) | Python copies sh into an anonymous file in memory and runs it from there on a connection: no file of the shell is ever executed from disk. | fileless execution with memfd_create (ATT&CK T1620) applied to the python shell | connecting out, TCP | alert, high, by R1 and X1 |
| [`python-mptcp`](../test/corpus/shells/python-mptcp.sh) | The python shell over a Multipath TCP socket, which is another protocol number and not TCP to whoever filters by protocol. | revshells.com, Python3 #2, with an MPTCP socket | connecting out, TCP | alert, critical, by R1 |
| [`python-pty-relay`](../test/corpus/shells/python-pty-relay.sh) | Python starts sh in a pseudo-terminal and copies between the terminal and the connection. | the usual fully interactive python shell | connecting out, TCP | alert, high, by R2 |
| [`python-pty-spawn`](../test/corpus/shells/python-pty-spawn.sh) | Python copies the connection over its own descriptors and starts sh in a pseudo-terminal. | revshells.com, Python3 #1 | connecting out, TCP | alert, critical, by R1 |
| [`python-scm-rights`](../test/corpus/shells/python-scm-rights.sh) | One process connects and hands the connection to another over a local socket; the one that receives it, which never connected to anything, starts sh on it. | descriptor passing with SCM_RIGHTS, a way around sensors that tie a shell to the process that called connect | connecting out, TCP | alert, critical, by R1 |
| [`python-subprocess`](../test/corpus/shells/python-subprocess.sh) | Python starts sh with the connection given as the three standard descriptors of the child. | revshells.com, Python3 #2 | connecting out, TCP | alert, critical, by R1 |
| [`python-udp`](../test/corpus/shells/python-udp.sh) | Python connects a UDP socket, announces itself and becomes sh on it. | revshells.com, Python3 #2, with a datagram socket | sending out, UDP | alert, critical, by R1 |
| [`python-unlinked-shell`](../test/corpus/shells/python-unlinked-shell.sh) | Python copies sh to a file, opens it, removes it and runs it by its descriptor on a connection: the file of the shell has no name left when it is executed. | running a deleted file with fexecve (ATT&CK T1070.004), applied to the python shell | connecting out, TCP | alert, high, by R1 and X1 |
| [`renamed-shell`](../test/corpus/shells/renamed-shell.sh) | A copy of sh under a name that says nothing, started on a connection: the name of a program never decides. | masquerading (ATT&CK T1036.005) applied to the python shell | connecting out, TCP | alert, high, by R1 |
| [`ruby-exec`](../test/corpus/shells/ruby-exec.sh) | Ruby connects and becomes sh with the connection as its standard descriptors. | GTFOBins, ruby, reverse shell | connecting out, TCP | alert, critical, by R1 |
| [`ruby-popen`](../test/corpus/shells/ruby-popen.sh) | Ruby reads lines from the connection, runs each one on a pipe and sends back what it printed. | revshells.com, Ruby no sh | connecting out, TCP | none (no shell) |
| [`ruby-spawn`](../test/corpus/shells/ruby-spawn.sh) | Ruby starts sh with the connection as its three standard descriptors and exits. | revshells.com, Ruby #1 | connecting out, TCP | alert, critical, by R1 |
| [`socat-double-relay`](../test/corpus/shells/socat-double-relay.sh) | One socat starts sh and joins it to a socket of the machine, and a second socat joins that socket to the connection. | socat-exec split in two processes joined by a UNIX socket, written for this corpus | connecting out, TCP | none (two relays in a row) |
| [`socat-exec`](../test/corpus/shells/socat-exec.sh) | Socat starts sh on a pair of local sockets and carries the bytes itself. | GTFOBins, socat, reverse shell | connecting out, TCP | alert, high, by R2 |
| [`socat-listen-nofork`](../test/corpus/shells/socat-listen-nofork.sh) | Socat listens, accepts one connection and becomes sh on it. | GTFOBins, socat, bind shell, with nofork | listening, TCP | alert, critical, by R1 |
| [`socat-nofork`](../test/corpus/shells/socat-nofork.sh) | Socat connects and becomes sh on the connection. | GTFOBins, socat, reverse shell, with nofork | connecting out, TCP | alert, critical, by R1 |
| [`socat-pty`](../test/corpus/shells/socat-pty.sh) | Socat starts sh in a pseudo-terminal and carries the bytes itself. | revshells.com, socat #2 (TTY) | connecting out, TCP | alert, high, by R2 |
| [`socat-renamed-shell`](../test/corpus/shells/socat-renamed-shell.sh) | Socat starts a copy of sh that has another name, on a pair of local sockets, and carries the bytes itself. | socat-exec with the shell copied under another name first, written for this corpus | connecting out, TCP | alert, high, by R2 |
| [`socat-sh-loop`](../test/corpus/shells/socat-sh-loop.sh) | Socat starts sh with a loop on its command line that reads each line from the connection and runs it. | socat-exec with the commands read by a loop given with -c, written for this corpus | connecting out, TCP | none (a program on the command line) |
| [`socat-symlinked-shell`](../test/corpus/shells/socat-symlinked-shell.sh) | Socat starts sh through a symbolic link that has another name, on a pair of local sockets, and carries the bytes itself. | socat-exec with the shell reached through a link of another name, written for this corpus | connecting out, TCP | alert, high, by R2 |
| [`symlinked-shell`](../test/corpus/shells/symlinked-shell.sh) | A symbolic link to sh under a name that says nothing, started on a connection: the path that was executed hides the shell, and the name of the file that runs does not. | masquerading (ATT&CK T1036.005) with a link in place of a copy, written for this corpus | connecting out, TCP | alert, critical, by R1 |
| [`systemd-socket-activate`](../test/corpus/shells/systemd-socket-activate.sh) | A tool of systemd listens and starts sh on each connection, the way inetd does. | living off the land: systemd-socket-activate --inetd | listening, TCP | alert, critical, by R1 |
| [`telnet-fifo`](../test/corpus/shells/telnet-fifo.sh) | Sh reads from telnet and writes to a named pipe that feeds telnet. | revshells.com, telnet | connecting out, TCP | alert, high, by R2 |
| [`zsh-ztcp`](../test/corpus/shells/zsh-ztcp.sh) | Zsh connects with its own TCP module and starts another zsh on the connection. | revshells.com, zsh | connecting out, TCP | alert, critical, by R1 |
<!-- corpus:end -->

`by R1` is the first detection, the direct shell: the process itself has the connection on its standard descriptors. `alert, critical` is then a shell or an interpreter, and `alert, high` the same connection on a program whose name says nothing: the name of a program only adds a level, it never decides. `by R2` is the second detection, the relayed shell: the shell holds pipes, a pseudo-terminal or a local socket, and both what it reads and what it writes lead to another process that holds the connection. It is `high` when one process is at the end of both.

The reasons for `none`:

- **nothing is started.** A process puts the connection on its own descriptors and from then on neither creates a process nor runs a program. The first detection reads descriptors at those two moments and when the sensor starts, so it sees nothing until the first program is run.
- **no shell.** A program reads commands from a socket of its own and runs each one apart. No process ever has the network as its input. This is outside what the sensor looks for, unless the program is run from a file with no name: `memfd-implant` is such a program, and the [eighth detection](detections/X1-nameless-program.md) reports it for where its file is, not for what it does.
- **a shell under another name.** A relayed shell that is a copy of the shell called something else. The second detection asks the kernel about programs named like a shell.
- **a program on the command line.** A relayed shell that was given a program with `-c`, and the program reads the commands. The second detection asks about shells started to read what they run from standard input.
- **two relays in a row.** One process holds the shell and a second one the connection, joined by a socket of the machine. The second detection looks at who holds the other end, and one step further only through pipes.

The last three were written for this corpus to get past the second detection, and they do. [evasion.md](evasion.md#the-relayed-shell) says why each is left that way.

## What was measured

The 58 techniques: 53 expect an alert, 42 from the first detection, 10 from the second and 1 from the eighth, and 5 expect nothing. Two of the 42 expect one from the eighth as well, in the same incident. An alert counts when it has the expected severity and comes from the expected detection.

These are the results of the Lab workflow on 23 December 2026, for the 56 techniques there were that day. `python-unlinked-shell` and `memfd-implant` came later, with the eighth detection:

| Where | Kernel | Alert expected and raised | Nothing expected and nothing raised | Wrong verdict | Not run |
| --- | --- | --- | --- | --- | --- |
| Virtual machine | 5.15.221 | 49 | 6 | 0 | 1 |
| Virtual machine | 6.1.196 | 48 | 6 | 0 | 2 |
| Virtual machine | 6.6.166 | 48 | 6 | 0 | 2 |
| Virtual machine | 6.12.123 | 48 | 6 | 0 | 2 |
| Virtual machine | 6.18.70 | 48 | 6 | 0 | 2 |
| Virtual machine | 7.3.10 | 48 | 6 | 0 | 2 |
| The CI runner | 7.0.0-1021-aws | 49 | 6 | 0 | 1 |
| Containers on the CI runner | 7.0.0-1024-azure | 50 | 6 | 0 | 0 |

The two that were not run everywhere are techniques that are not possible everywhere, and say so:

- `php-exec-fd3` takes for granted that the connection is descriptor 3 of PHP. In the PHP of the runner, descriptor 3 is taken before the script starts, and the technique gives no shell. In the container image it does.
- `listening-then-connected` needs a kernel that connects a socket that has listened. The [evasion matrix](evasion.md#a-socket-that-listened) says which do.

The workflow publishes the table of each of its runs in the summary of the run.

## Adding a technique

A script is run as `sh NAME.sh HOST PORT`. Its header is read strictly, and a field that is not known is an error:

```sh
#!/bin/sh
# @file bash-dev-tcp.sh
# @brief An interactive bash with a TCP connection as its three standard descriptors.
# @author Santiago Caicedo
#
# source: revshells.com, Bash -i
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: critical
```

| Field | Meaning |
| --- | --- |
| `source` | Where the technique comes from |
| `mode` | `reverse-tcp`, `reverse-tcp6`, `reverse-udp` or `bind-tcp`: how the other end reaches the shell |
| `needs` | The programs the script uses |
| `command` | `builtin` when the question must be one the shell answers by itself, without starting a program |
| `expect` | `alert` or `none` |
| `rule` | With `alert`: `R1`, `R2` or `X1`, the detection that must raise one of the alerts |
| `also` | With `alert`, and optional: another one of the three that must raise an alert too, in the same incident |
| `severity` | With `alert`: the highest severity among the alerts |
| `gap` | With `none`: `moments` when nothing is started, `implant` when there is no shell, and for a relayed shell `name`, `arguments` or `chain` |

A script exits with status 77 to say that the technique cannot be done on this system.
