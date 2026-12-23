# Getting past the sensor: what was measured

A sensor that does not say what it misses cannot be trusted with what it reports. This page is the list of ways around the first detection, a shell whose standard descriptors are a network socket, each one tried against the sensor. The result column is what was measured, not what was expected, and every row names the script of the [attack corpus](corpus.md) or the test that measures it, so it is measured again on every kernel of the matrix when the code changes.

The detection is a statement about state: at the moment a process is created, at the moment it runs a program, and for every process that exists when the sensor starts, descriptors 0, 1 and 2 are read from the kernel. How the socket got there is never looked at. Most of what follows is a consequence of that.

## Caught

| What the attacker does | Result | Measured by |
| --- | --- | --- |
| Puts the socket on the descriptors with `fcntl` and `F_DUPFD`, never calling `dup2` or `dup3` | Alert. No call is watched; the state is read | [`python-fcntl-dupfd`](../test/corpus/r1/python-fcntl-dupfd.sh) |
| Has one process connect and hand the socket to another with `SCM_RIGHTS`, so that the shell belongs to a process that never connected | Alert | [`python-scm-rights`](../test/corpus/r1/python-scm-rights.sh) |
| Makes every system call through the 32-bit `int 0x80` gate, which sensors that hook the 64-bit entry points do not see | Alert. No hook is a system call | [`c-int80`](../test/corpus/r1/c-int80.sh) |
| Uses UDP, IPv6 or Multipath TCP instead of TCP over IPv4 | Alert. Any socket of the internet families counts | [`bash-dev-udp`](../test/corpus/r1/bash-dev-udp.sh), [`python-udp`](../test/corpus/r1/python-udp.sh), [`python-ipv6`](../test/corpus/r1/python-ipv6.sh), [`python-mptcp`](../test/corpus/r1/python-mptcp.sh) |
| Listens instead of connecting out | Alert on the accepted connection | [`python-bind`](../test/corpus/r1/python-bind.sh), [`perl-bind`](../test/corpus/r1/perl-bind.sh), [`c-bind`](../test/corpus/r1/c-bind.sh), [`socat-listen-nofork`](../test/corpus/r1/socat-listen-nofork.sh), [`systemd-socket-activate`](../test/corpus/r1/systemd-socket-activate.sh) |
| Copies the shell under a name that says nothing | Alert, one level lower: `high` and not `critical`. The name of a program adds a level and never decides | [`renamed-shell`](../test/corpus/r1/renamed-shell.sh) |
| Forges the name in the arguments, for example that of a kernel thread | Alert, `critical`. The arguments are shown and never trusted | [`fake-argv0`](../test/corpus/r1/fake-argv0.sh) |
| Runs the shell from memory with `memfd_create`, with no file of it on disk | Alert, `high` | [`python-memfd`](../test/corpus/r1/python-memfd.sh) |
| Runs the dynamic loader and has it load the shell, so that the program executed is `ld.so` | Alert, `high` | [`ld-so-loader`](../test/corpus/r1/ld-so-loader.sh) |
| Detaches: new session, background, a parent that exits at once | Alert. The lineage is kept from the events, not from who the parent is now | [`bash-detached`](../test/corpus/r1/bash-detached.sh), [`perl-io-system`](../test/corpus/r1/perl-io-system.sh), [`ruby-spawn`](../test/corpus/r1/ruby-spawn.sh) |
| Never executes a shell on the socket: an interpreter keeps the socket on its own descriptors and creates processes | Alert when the first process is created | [`python-pty-spawn`](../test/corpus/r1/python-pty-spawn.sh), [`perl-io-system`](../test/corpus/r1/perl-io-system.sh) |
| Was already running when the sensor started | Alert at startup, from the snapshot of the processes that exist | `TestProcessAlreadyRunningOnAConnectionIsFoundAtStartup` |
| Starts the shell on a socket that is listening, which is not a signal, and then turns that socket into a connection from a process that shares it | Alert at the first program the shell runs. Kernel 5.15 lets the socket be connected; 6.1 and later refuse, and leave a socket that no longer listens, which is a signal too | [`listening-then-connected`](../test/corpus/r1/listening-then-connected.sh), `TestSocketThatListenedAndIsConnectedLaterIsCaughtAtTheFirstProgram` |
| Borrows an exception: runs something else in the place an exception names, runs the excepted program somewhere else, or replaces the program an exception descends from | Alert. An exception is the identity of a file that root controls, checked on every event, together with where it runs | `TestAnExceptionCoversOneProgramInOnePlace` |
| Floods the sensor with events so that the kernel drops some | The loss is counted and reported; a process whose creation was lost is still placed in its lineage | `TestLossIsReported`, the property tests of the process table |

## Missed

| What the attacker does | Result | Measured by |
| --- | --- | --- |
| Relays the shell: it holds pipes, a pseudo-terminal or a local socket, and another process carries the bytes to the network | **No alert.** This detection looks at one process at a time. It is what the second detection is for | [`nc-mkfifo`](../test/corpus/r1/nc-mkfifo.sh), [`ncat-exec`](../test/corpus/r1/ncat-exec.sh), [`socat-exec`](../test/corpus/r1/socat-exec.sh), [`socat-pty`](../test/corpus/r1/socat-pty.sh), [`node-pipe`](../test/corpus/r1/node-pipe.sh), [`python-pty-relay`](../test/corpus/r1/python-pty-relay.sh), [`telnet-fifo`](../test/corpus/r1/telnet-fifo.sh) |
| Puts the connection on the descriptors of a process and from then on neither creates a process nor runs a program: a shell that is only given its built-in commands | **No alert until the first program is run**, and then the alert is `critical`. The window is as long as the attacker can do without a program | [`bash-builtins-only`](../test/corpus/r1/bash-builtins-only.sh) raises nothing; [`bash-builtins-then-command`](../test/corpus/r1/bash-builtins-then-command.sh) is the same shell asked for one program |
| Uses no shell: an implant reads commands from a socket of its own and runs each one apart | **No alert.** No process ever has the network as its input. Outside what this sensor looks for | [`ruby-popen`](../test/corpus/r1/ruby-popen.sh), [`gawk-inet`](../test/corpus/r1/gawk-inet.sh) |

The second row is the price of reading state at three moments instead of following every call that moves a descriptor. What it buys is the first table: nothing there depends on which call the attacker chose.

## Not an evasion, but worth knowing

- **The alert can name a copy of the shell that started the program.** Some shells, dash among them, carry out `program <&3 >&3` by putting the connection on their own descriptors and then creating the process. For an instant the new process is a copy of the shell that holds the connection, and that is what the alert is about: it says `sh`, and `critical`, a moment before the process becomes the program. Nothing is missed, but the severity is one level higher than the program alone would get, and an [exception](exceptions.md) for the program does not cover that copy.
- **A program that is a script gets no level for its name.** The kernel names the process after the script, not after its interpreter.

## Not measured yet

- A connection made through `io_uring`. Nothing the detection reads depends on how the socket was connected, but no script tries it yet.
- SCTP. It is a socket of the internet families and is treated as one; the lab has no technique for it.
- An attacker who is root and turns on the sensor itself: unloading its programs or killing it. Nothing here prevents that.
