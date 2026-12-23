# The attack corpus

A detection is worth what it was tried against. The corpus is that: ways of getting a shell over the network, one per script, taken from what attackers actually use ([revshells.com](https://www.revshells.com/), [GTFOBins](https://gtfobins.github.io/), MITRE ATT&CK) and from the list of ways around a sensor like this one. Every script says in its header what the sensor is expected to answer, and the lab runs all of them against the real sensor and checks it.

A technique the sensor misses belongs here as much as one it catches. It is written down with the verdict `none` and the reason, so that what is missed is measured, and stays measured when the code changes. [evasion.md](evasion.md) reads the results from the side of the attacker.

## Running it

```console
$ make lab                 # in a virtual machine, kernel 6.12
$ make lab KERNEL=5.15     # or any kernel of the matrix
```

The lab starts the sensor wired as the command wires it, and for each script:

1. plays the other end. It listens for the shell, or connects to it if the technique is a bind shell.
2. asks the shell a question: a sum of two random numbers. The answer is not in the question, so a terminal that echoes the command back is not taken for a shell that ran it. **A technique that does not give a working shell fails the run**: a verdict about a shell that never worked says nothing.
3. waits until the sensor has seen everything the technique did, and collects the alerts about a process on that connection or below the script.
4. compares what was raised, and its highest severity, with what the script declares.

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
| [`bash-builtins-only`](../test/corpus/r1/bash-builtins-only.sh) | Bash moves the connection over its own descriptors and runs only its own built-in commands: no process is created or replaced after that. | docs/evasion.md, a process that starts nothing | connecting out, TCP | none (nothing is started) |
| [`bash-builtins-then-command`](../test/corpus/r1/bash-builtins-then-command.sh) | The same bash, until it is asked for a command that is a program. | docs/evasion.md, the same process once it starts a program | connecting out, TCP | alert, critical |
| [`bash-detached`](../test/corpus/r1/bash-detached.sh) | The bash shell started in a new session, in the background, immune to hangups, by a parent that exits. | revshells.com, Bash -i, with the usual way of leaving it running | connecting out, TCP | alert, critical |
| [`bash-dev-tcp`](../test/corpus/r1/bash-dev-tcp.sh) | An interactive bash with a TCP connection as its three standard descriptors. | revshells.com, Bash -i | connecting out, TCP | alert, critical |
| [`bash-dev-udp`](../test/corpus/r1/bash-dev-udp.sh) | An interactive sh on a UDP socket. | revshells.com, Bash udp | sending out, UDP | alert, critical |
| [`bash-fd-196`](../test/corpus/r1/bash-fd-196.sh) | Bash opens the connection as descriptor 196 and starts sh on it. | revshells.com, Bash 196 | connecting out, TCP | alert, critical |
| [`bash-fd-5`](../test/corpus/r1/bash-fd-5.sh) | Sh started with the connection opened as descriptor 5 and copied over 0, 1 and 2. | revshells.com, Bash 5 | connecting out, TCP | alert, critical |
| [`bash-read-line`](../test/corpus/r1/bash-read-line.sh) | Bash reads lines from the connection through cat and runs each one with its output on the connection. | revshells.com, Bash read line | connecting out, TCP | alert, medium |
| [`busybox-nc-e`](../test/corpus/r1/busybox-nc-e.sh) | The netcat of BusyBox connects and becomes the shell of the system on the connection. | revshells.com, BusyBox nc -e | connecting out, TCP | alert, critical |
| [`busybox-sh`](../test/corpus/r1/busybox-sh.sh) | Python connects and becomes the shell that BusyBox carries inside, which is the shell of small systems; the process is named busybox. | revshells.com, Python #1, with the shell of BusyBox | connecting out, TCP | alert, critical |
| [`c-bind`](../test/corpus/r1/c-bind.sh) | A small compiled program listens, accepts one connection and becomes sh on it. | the classic C bind shell | listening, TCP | alert, critical |
| [`c-dup2-execve`](../test/corpus/r1/c-dup2-execve.sh) | A small compiled program connects, copies the connection over its standard descriptors and becomes sh. | the classic C reverse shell, revshells.com, C | connecting out, TCP | alert, critical |
| [`c-int80`](../test/corpus/r1/c-int80.sh) | A 32-bit program with no C library makes every system call through the old int 0x80 gate: socket, connect, dup2 and execve of sh. | a way around sensors that hook the 64-bit system call entry points | connecting out, TCP | alert, critical |
| [`fake-argv0`](../test/corpus/r1/fake-argv0.sh) | The bash shell started under the name of a kernel thread in its arguments: what a program says it is called decides nothing. | masquerading (ATT&CK T1036.004) applied to the bash shell | connecting out, TCP | alert, critical |
| [`gawk-inet`](../test/corpus/r1/gawk-inet.sh) | Gawk reads lines from its own network file, runs each one as a coprocess and sends back what it printed. | revshells.com, Awk | connecting out, TCP | none (no shell) |
| [`gdb-python`](../test/corpus/r1/gdb-python.sh) | The python inside gdb connects and starts sh on the connection. | GTFOBins, gdb, reverse shell | connecting out, TCP | alert, critical |
| [`ld-so-loader`](../test/corpus/r1/ld-so-loader.sh) | Python puts the connection on its descriptors and runs the dynamic loader, which loads sh: the program that is executed is the loader and not a shell. | indirect execution through ld.so (ATT&CK T1218), applied to the python shell | connecting out, TCP | alert, high |
| [`listening-then-connected`](../test/corpus/r1/listening-then-connected.sh) | A shell is started on a socket that is listening, which is not a signal, and its parent then turns that same socket into a connection; the shell is caught at the first program it runs. Not every kernel lets the socket be connected. | docs/evasion.md, a way around the exclusion of listening sockets | connecting out, TCP | alert, critical |
| [`nc-mkfifo`](../test/corpus/r1/nc-mkfifo.sh) | Sh reads a named pipe and writes to nc, which carries the bytes to and from the connection. | revshells.com, nc mkfifo | connecting out, TCP | none (relayed shell) |
| [`ncat-exec`](../test/corpus/r1/ncat-exec.sh) | Ncat starts sh on pipes and carries the bytes itself. | revshells.com, ncat -e | connecting out, TCP | none (relayed shell) |
| [`node-pipe`](../test/corpus/r1/node-pipe.sh) | Node starts sh on pipes and copies between them and the connection. | revshells.com, node.js #2 | connecting out, TCP | none (relayed shell) |
| [`node-stdio-socket`](../test/corpus/r1/node-stdio-socket.sh) | Node starts sh and hands it the connection itself as its standard descriptors. | revshells.com, node.js, with the socket given to the child instead of piped | connecting out, TCP | alert, critical |
| [`perl-bind`](../test/corpus/r1/perl-bind.sh) | Perl listens, accepts one connection and becomes sh on it. | revshells.com, Perl Bind | listening, TCP | alert, critical |
| [`perl-io-system`](../test/corpus/r1/perl-io-system.sh) | A perl that left its parent reads lines from the connection and runs each with system, which inherits the connection. | revshells.com, Perl no sh | connecting out, TCP | alert, critical |
| [`perl-socket-exec`](../test/corpus/r1/perl-socket-exec.sh) | Perl connects, reopens its standard descriptors on the connection and becomes sh. | revshells.com, Perl | connecting out, TCP | alert, critical |
| [`php-exec-fd3`](../test/corpus/r1/php-exec-fd3.sh) | Php connects and runs sh with its descriptors redirected to descriptor 3, where the connection is expected to be. | revshells.com, PHP exec | connecting out, TCP | alert, critical |
| [`php-proc-open`](../test/corpus/r1/php-proc-open.sh) | Php starts sh with the connection given as the three standard descriptors of the child. | revshells.com, PHP proc_open | connecting out, TCP | alert, critical |
| [`proc-self-exe`](../test/corpus/r1/proc-self-exe.sh) | Bash opens the connection and executes itself again through /proc/self/exe with the connection on its descriptors, so the kernel names the process exe and not after a shell. | docs/evasion.md, the name of a process | connecting out, TCP | alert, high |
| [`python-bind`](../test/corpus/r1/python-bind.sh) | Python listens, accepts one connection and starts sh on it. | revshells.com, Python3 Bind | listening, TCP | alert, critical |
| [`python-exec`](../test/corpus/r1/python-exec.sh) | Python copies the connection over its own descriptors and becomes sh, with no new process. | GTFOBins, python, reverse shell | connecting out, TCP | alert, critical |
| [`python-fcntl-dupfd`](../test/corpus/r1/python-fcntl-dupfd.sh) | Python puts the connection on its standard descriptors with fcntl and F_DUPFD, never calling dup2 or dup3, and becomes sh. | a way around sensors that watch dup2 and dup3, applied to the python shell | connecting out, TCP | alert, critical |
| [`python-ipv6`](../test/corpus/r1/python-ipv6.sh) | The python shell over IPv6. | revshells.com, Python3 #2, with an IPv6 socket | connecting out, TCP over IPv6 | alert, critical |
| [`python-memfd`](../test/corpus/r1/python-memfd.sh) | Python copies sh into an anonymous file in memory and runs it from there on a connection: no file of the shell is ever executed from disk. | fileless execution with memfd_create (ATT&CK T1620) applied to the python shell | connecting out, TCP | alert, high |
| [`python-mptcp`](../test/corpus/r1/python-mptcp.sh) | The python shell over a Multipath TCP socket, which is another protocol number and not TCP to whoever filters by protocol. | revshells.com, Python3 #2, with an MPTCP socket | connecting out, TCP | alert, critical |
| [`python-pty-relay`](../test/corpus/r1/python-pty-relay.sh) | Python starts sh in a pseudo-terminal and copies between the terminal and the connection. | the usual fully interactive python shell | connecting out, TCP | none (relayed shell) |
| [`python-pty-spawn`](../test/corpus/r1/python-pty-spawn.sh) | Python copies the connection over its own descriptors and starts sh in a pseudo-terminal. | revshells.com, Python3 #1 | connecting out, TCP | alert, critical |
| [`python-scm-rights`](../test/corpus/r1/python-scm-rights.sh) | One process connects and hands the connection to another over a local socket; the one that receives it, which never connected to anything, starts sh on it. | descriptor passing with SCM_RIGHTS, a way around sensors that tie a shell to the process that called connect | connecting out, TCP | alert, critical |
| [`python-subprocess`](../test/corpus/r1/python-subprocess.sh) | Python starts sh with the connection given as the three standard descriptors of the child. | revshells.com, Python3 #2 | connecting out, TCP | alert, critical |
| [`python-udp`](../test/corpus/r1/python-udp.sh) | Python connects a UDP socket, announces itself and becomes sh on it. | revshells.com, Python3 #2, with a datagram socket | sending out, UDP | alert, critical |
| [`renamed-shell`](../test/corpus/r1/renamed-shell.sh) | A copy of sh under a name that says nothing, started on a connection: the name of a program never decides. | masquerading (ATT&CK T1036.005) applied to the python shell | connecting out, TCP | alert, high |
| [`ruby-exec`](../test/corpus/r1/ruby-exec.sh) | Ruby connects and becomes sh with the connection as its standard descriptors. | GTFOBins, ruby, reverse shell | connecting out, TCP | alert, critical |
| [`ruby-popen`](../test/corpus/r1/ruby-popen.sh) | Ruby reads lines from the connection, runs each one on a pipe and sends back what it printed. | revshells.com, Ruby no sh | connecting out, TCP | none (no shell) |
| [`ruby-spawn`](../test/corpus/r1/ruby-spawn.sh) | Ruby starts sh with the connection as its three standard descriptors and exits. | revshells.com, Ruby #1 | connecting out, TCP | alert, critical |
| [`socat-exec`](../test/corpus/r1/socat-exec.sh) | Socat starts sh on a pair of local sockets and carries the bytes itself. | GTFOBins, socat, reverse shell | connecting out, TCP | none (relayed shell) |
| [`socat-listen-nofork`](../test/corpus/r1/socat-listen-nofork.sh) | Socat listens, accepts one connection and becomes sh on it. | GTFOBins, socat, bind shell, with nofork | listening, TCP | alert, critical |
| [`socat-nofork`](../test/corpus/r1/socat-nofork.sh) | Socat connects and becomes sh on the connection. | GTFOBins, socat, reverse shell, with nofork | connecting out, TCP | alert, critical |
| [`socat-pty`](../test/corpus/r1/socat-pty.sh) | Socat starts sh in a pseudo-terminal and carries the bytes itself. | revshells.com, socat #2 (TTY) | connecting out, TCP | none (relayed shell) |
| [`systemd-socket-activate`](../test/corpus/r1/systemd-socket-activate.sh) | A tool of systemd listens and starts sh on each connection, the way inetd does. | living off the land: systemd-socket-activate --inetd | listening, TCP | alert, critical |
| [`telnet-fifo`](../test/corpus/r1/telnet-fifo.sh) | Sh reads from telnet and writes to a named pipe that feeds telnet. | revshells.com, telnet | connecting out, TCP | none (relayed shell) |
| [`zsh-ztcp`](../test/corpus/r1/zsh-ztcp.sh) | Zsh connects with its own TCP module and starts another zsh on the connection. | revshells.com, zsh | connecting out, TCP | alert, critical |
<!-- corpus:end -->

`alert, critical` is a shell or an interpreter with a connection as its input and its output. `alert, high` is the same connection on a program whose name says nothing: the name of a program only adds a level, it never decides. The three reasons for `none`:

- **relayed shell.** The shell holds pipes, a pseudo-terminal or a local socket, and another process carries the bytes to the network. The first detection looks at one process at a time and cannot see it. It is the subject of the second detection.
- **nothing is started.** A process puts the connection on its own descriptors and from then on neither creates a process nor runs a program. The sensor reads descriptors at those two moments and when it starts, so it sees nothing until the first program is run.
- **no shell.** A program reads commands from a socket of its own and runs each one apart. No process ever has the network as its input. This is outside what the sensor looks for.

## What was measured

The 50 techniques: 40 expect an alert and 10 expect nothing. These are the results of the Lab workflow on 23 December 2026:

| Where | Kernel | Alert expected and raised | Nothing expected and nothing raised | Wrong verdict | Not run |
| --- | --- | --- | --- | --- | --- |
| Virtual machine | 5.15.221 | 39 | 10 | 0 | 1 |
| Virtual machine | 6.1.196 | 38 | 10 | 0 | 2 |
| Virtual machine | 6.6.166 | 38 | 10 | 0 | 2 |
| Virtual machine | 6.12.123 | 38 | 10 | 0 | 2 |
| Virtual machine | 6.18.70 | 38 | 10 | 0 | 2 |
| Virtual machine | 7.3.10 | 38 | 10 | 0 | 2 |
| The CI runner | 7.0.0-1024-azure | 39 | 10 | 0 | 1 |
| Containers on the CI runner | 7.0.0-1024-azure | 40 | 10 | 0 | 0 |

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
# severity: critical
```

| Field | Meaning |
| --- | --- |
| `source` | Where the technique comes from |
| `mode` | `reverse-tcp`, `reverse-tcp6`, `reverse-udp` or `bind-tcp`: how the other end reaches the shell |
| `needs` | The programs the script uses |
| `command` | `builtin` when the question must be one the shell answers by itself, without starting a program |
| `expect` | `alert` or `none` |
| `severity` | With `alert`: the highest severity among the alerts |
| `gap` | With `none`: `R2` for a relayed shell, `moments` when nothing is started, `implant` when there is no shell |

A script exits with status 77 to say that the technique cannot be done on this system.
