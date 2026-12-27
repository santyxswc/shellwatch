# The benign suite

A detector is measured from two sides. The [attack corpus](corpus.md) asks what it catches. This suite asks what it says about work that looks like an attack and is not: logging in over ssh, copying files, piping an installer into a shell, building in containers. A sensor that is right about attacks and loud about administrators gets turned off.

Each scenario is one script in [`test/corpus/benign`](../test/corpus/benign). It sets up what it needs on the loopback, an sshd or a web server of its own, does the thing, and checks that the thing worked: a scenario that does not do its job fails the run instead of counting as quiet.

## How a scenario is judged

The suite runs twice next to the real sensor.

1. **With no exceptions.** A scenario must raise nothing, with three exceptions that a scenario declares in its header:
   - a program that is handed a connection as its standard descriptors by design, the way inetd starts a service. That is exactly what the first detection looks for, and it raises an alert about the program;
   - a program that holds a connection and drives a shell with it by design, as sshd does for a login. That is exactly what the second detection looks for, and it raises an alert about the shell, which names the program as its relay;
   - a program that runs a copy of itself that has no name in any directory by design, as a container runtime does before it goes into a container. That is what the eighth detection looks for, and it raises a `low` alert about the copy, which names the program as the one that asked.

   The alerts must be those and nothing else, and each must come: a scenario that declares a program and raises nothing has a header that is out of date.
2. **With an exception for each of those programs**, written the way an operator would write it after seeing the alert: the rule, the executable, and the program it descends from. For the eighth detection the executable is the program that asked. Now nothing at all may be raised, and every exception must have applied at least once.

```console
$ make lab KERNEL=6.12     # the attack corpus and the benign suite, in a virtual machine
```

The Lab workflow runs it where it runs the corpus: in a virtual machine on each kernel of the matrix, on the CI runner, and on the runner with the container image at hand, which is what the two scenarios with Docker need.

## The scenarios

This table is written from the headers of the scripts; a test fails when the two differ.

<!-- benign:begin -->
| Scenario | What it does | Handed a connection by design | Drives a shell by design | Runs a copy of itself by design |
| --- | --- | --- | --- | --- |
| [`ansible-command`](../test/corpus/benign/ansible-command.sh) | A command run with ansible on another machine, which it reaches over ssh. | `sshd-session`, `sshd-auth`, below `sshd` | nothing | nothing |
| [`bash-health-check`](../test/corpus/benign/bash-health-check.sh) | The health check of a container image that has no curl: bash opens the connection, and grep reads the answer straight from it. | `grep`, below `bash` | nothing | nothing |
| [`build-and-run-test`](../test/corpus/benign/build-and-run-test.sh) | A program is compiled in a temporary directory and run from there, the way go test and a build system run what they have just built. | nothing | nothing | nothing |
| [`curl-pipe-sh`](../test/corpus/benign/curl-pipe-sh.sh) | An installer downloaded with curl and piped into sh, with what it prints kept by tee. | nothing | nothing | nothing |
| [`docker-build`](../test/corpus/benign/docker-build.sh) | An image built with docker, with a step that runs a command in a container. | nothing | nothing | nothing |
| [`docker-exec`](../test/corpus/benign/docker-exec.sh) | A container started with docker and commands run inside it, with a pipe and with a terminal, also on a network with names. | nothing | nothing | nothing |
| [`git-clone-http`](../test/corpus/benign/git-clone-http.sh) | A repository cloned with git over HTTP, then built and tested, as a CI job does. | nothing | nothing | nothing |
| [`git-over-ssh`](../test/corpus/benign/git-over-ssh.sh) | A repository cloned with git over ssh. | `sshd-session`, `sshd-auth`, below `sshd` | nothing | nothing |
| [`inetd-echo`](../test/corpus/benign/inetd-echo.sh) | An echo service started on each accepted connection with the connection as its input and output, the way inetd and systemd socket activation do. | `cat`, below `systemd-socket-activate` | nothing | nothing |
| [`make-jobs`](../test/corpus/benign/make-jobs.sh) | A build with make running several jobs at once. | nothing | nothing | nothing |
| [`nc-client`](../test/corpus/benign/nc-client.sh) | A request sent with nc from a pipeline, and the answer read back. | nothing | nothing | nothing |
| [`npm-install`](../test/corpus/benign/npm-install.sh) | A project installed with npm, which runs the script the project asks for once it is installed. | nothing | nothing | nothing |
| [`reexec-after-upgrade`](../test/corpus/benign/reexec-after-upgrade.sh) | A running program has its file replaced by a new one and then runs itself again by /proc/self/exe, the way a daemon does after an upgrade: the file it runs again has no name left. | nothing | nothing | nothing |
| [`root-by-the-rules`](../test/corpus/benign/root-by-the-rules.sh) | An ordinary user becomes root with a set-user-ID program and is asked for a password by su, and makes a user namespace where it is root; root gives up its privileges for a command. | nothing | nothing | nothing |
| [`rsync-daemon`](../test/corpus/benign/rsync-daemon.sh) | A directory fetched from an rsync daemon, which serves each connection from a process of its own. | nothing | nothing | nothing |
| [`rsync-over-ssh`](../test/corpus/benign/rsync-over-ssh.sh) | A directory synchronised with rsync over ssh. | `sshd-session`, `sshd-auth`, below `sshd` | nothing | nothing |
| [`scp-copy`](../test/corpus/benign/scp-copy.sh) | A file copied to another machine with scp. | `sshd-session`, `sshd-auth`, below `sshd` | nothing | nothing |
| [`self-copy-in-memory`](../test/corpus/benign/self-copy-in-memory.sh) | A program copies its own file into an anonymous file in memory and runs the copy, the way runc and crun do before they go into a container so that nothing in the container can write to the program. | nothing | nothing | `python3`, below `sh` |
| [`socat-service`](../test/corpus/benign/socat-service.sh) | A network service made with socat, which starts a program for each connection and carries the bytes itself. | nothing | nothing | nothing |
| [`ssh-command`](../test/corpus/benign/ssh-command.sh) | A command run on another machine over ssh, with no terminal. | `sshd-session`, `sshd-auth`, below `sshd` | nothing | nothing |
| [`ssh-login-shell`](../test/corpus/benign/ssh-login-shell.sh) | An interactive login over ssh: the shell of the account in a terminal, with commands typed into it. | `sshd-session`, `sshd-auth`, below `sshd` | `sshd-session`, below `sshd` | nothing |
| [`ssh-script-stdin`](../test/corpus/benign/ssh-script-stdin.sh) | Commands sent one after another over ssh to a shell that reads them from its standard input, as deployments do. | `sshd-session`, `sshd-auth`, below `sshd` | `sshd-session`, below `sshd` | nothing |
| [`ssh-terminal`](../test/corpus/benign/ssh-terminal.sh) | A command run over ssh with a terminal, as an interactive login gets. | `sshd-session`, `sshd-auth`, below `sshd` | nothing | nothing |
| [`tmux-session`](../test/corpus/benign/tmux-session.sh) | A command run in a new tmux session, in the background. | nothing | nothing | nothing |
<!-- benign:end -->

## What was measured

The 20 scenarios there were on 23 December 2026, as the Lab workflow ran them that day. `bash-health-check` came later, and so did the three about where the file of a program is: `build-and-run-test`, `reexec-after-upgrade` and `self-copy-in-memory`. Each row is one place; the columns count scenarios.

| Where | Kernel | Quiet as they are | Alerts by design, none with the exceptions | Any other alert | Not run |
| --- | --- | --- | --- | --- | --- |
| Virtual machine | 5.15.221, 6.1.196, 6.6.166, 6.12.123, 6.18.70, 7.3.10 | 9 | 8 | 0 | 3 |
| The CI runner | 7.0.0-1021-aws | 9 | 9 | 0 | 2 |
| The CI runner, with the container image | 7.0.0-1024-azure | 11 | 9 | 0 | 0 |

The alerts by design are `high`. The first detection raises one about the program that is handed the connection: `sshd-session` in the eight scenarios that go through sshd, and the program of the echo service. In two of those eight, the login and the script sent to `sh -s`, the second detection raises one more, about the shell that `sshd-session` drives. Four exceptions silence them all: `sshd-session` and `sshd-auth` below `sshd` and the program of the echo service below what starts it, for the first detection, and `sshd-session` below `sshd` as a relay, for the second.

What was not run somewhere cannot be done there, and the scenario says so: the two with Docker need a daemon and an image, which only the last row has, and ansible needs `/dev/shm`, which the virtual machines of the lab do not have. The workflow publishes the table of each of its runs in the summary of the run.

## What it found

- **sshd is three programs.** Since OpenSSH 9.8 the listener, `sshd`, starts `sshd-session` for every connection with the connection as its standard input, and since OpenSSH 10 `sshd-session` starts `sshd-auth` the same way for the part before the user is known. Both are handed the connection, so both raise an alert, and an exception for `sshd-session` alone leaves one alert per connection, about `sshd-auth`. The suite needs both.
- **What a login starts is not a direct shell, and it is a relayed one.** The shell of an ssh session sits on a pseudo-terminal or on pipes that `sshd-session` holds together with the connection. The first detection has nothing to say about it. The second does, in the two scenarios where a shell is left to read commands from the session: a login with a terminal, and commands sent one after another to `sh -s`. One exception for the second detection, which names `sshd-session` as a relay below `sshd`, silences both.
- **A command over ssh is not a relayed shell.** `ssh host command`, with or without a terminal, and scp, rsync, git and ansible over ssh, run the shell of the account with the command on its command line. Nobody types into that shell, and the second detection does not ask about it.
- **A shell that was sent its script and left alone is seen or not by a matter of milliseconds.** When a script is piped to `ssh host sh -s` and the stream is closed, sshd closes its end of the pipe of the shell as soon as it has passed the script on. From then on nobody holds the other end of what the shell reads, and whether the sensor asks before or after is a race. The scenario of the suite keeps the stream open while the work goes on, which is the case that does not depend on it; the exception covers both.
- **A terminal that nobody drives from the network raises nothing.** The shells of tmux sit on pseudo-terminals as the shell of a login does. The second detection asks who holds the other side, finds a process with no connection, and says nothing. The same goes for the shell that `curl … | sh | tee` starts: what it reads comes from a process with a connection and what it writes goes to one without.
- **A service that carries the bytes itself raises nothing.** socat with `fork` and an rsync daemon serve each connection from a process of its own that keeps the socket on another descriptor. Only a program that gets the socket as its standard descriptors is a signal.
- **A health check written in bash hands its connection to grep.** Images with no curl often check themselves with `/dev/tcp`, and `grep` then reads the answer from the socket. The alert is `medium`, comes again on every check, and is [counted after the third](alerts.md#the-same-alert-again). An exception for `grep` below `bash` silences it. When bash has the connection as its own standard input the alert is `high`, and rightly: that is the shape of a reverse shell.
- **A program that was just built, in a temporary directory, raises nothing.** Where a file is says little: compilers, test runners and installers run what they wrote a moment ago, from `/tmp` or from a directory of the user. The eighth detection asks whether the file has a name at all, and this one has.
- **A daemon that runs itself again after an upgrade raises nothing.** The file behind `/proc/self/exe` has no name left once the package manager has replaced it. It is the same file that the process was already running, so nothing new runs, and nothing is said.
- **A program that runs a copy of itself from memory is `low`.** runc and crun do it before they go into a container, so that nothing in the container can write to the program of the machine. The copy has the size of the program that asked, and only root can change that program. The alert is counted after the third, and an exception that names the program silences it.
- **Becoming root by the rules raises nothing.** A set-user-ID program run by an ordinary user, `su`, a user namespace where that user is root, and every change of user that a login over ssh makes go through the same function of the kernel as an [escalation](escalations.md). None of the detections of privileges says anything about them, and none needs an exception.
- **Everything else is silent as it is**: a clone over HTTP followed by a build, `make -j`, `npm install` with its script, a client of nc, and building and entering containers with Docker.

## The exception for sshd

The suite writes its exceptions with the lineage alone: `sshd-session` below `sshd`. That is enough for its own sshd, and it shows a limit worth knowing. sshd can be started by any user, with a configuration and keys of their own, and such an sshd is the same file as the one of the system: an exception that names only the lineage covers it too.

Naming the control group of the service as well leaves it out. `TestExceptionForTheServiceDoesNotCoverAnotherSshd` checks that: with an exception for `sshd-session` below `sshd` in `/system.slice/sshd.service`, the sshd that the scenario starts, which is not that service, raises its alert. [`examples/exceptions.yaml`](../examples/exceptions.yaml) has the two entries written that way.

Not measured here: a machine where logging in moves the session into a control group of the user. Both programs are handed the connection before that happens, so the exceptions for the first detection should hold, but none of the machines this runs on has a login manager to show it. The exception for the second detection is another matter: the `sshd-session` that drives the shell is asked about after the move, so that entry names the lineage alone, as [exceptions.md](exceptions.md#exceptions-for-a-relayed-shell) explains.

## What this is not

These scenarios are not a measure of how often the sensor is wrong on a real machine. They are the ordinary things most likely to look like a shell over the network, kept as a test so that a change to the detection that makes one of them loud fails the build. Running the sensor for days on a machine in use is a separate measurement, and it has not been done yet.

## Adding a scenario

1. Write a script in `test/corpus/benign`, starting with `#!/bin/sh` and the header below, that sources `lib/common.sh`, does one ordinary thing over the loopback, and ends with status 0 only if the thing worked.
2. End with status 77 where it cannot be done, for example because a daemon it needs is not running. A program that is missing needs no check: the lab looks for what `needs` lists.
3. Run `go test ./test/corpus/ -run TestDocumented -update` to put it in the table above, and `make lab`.

```sh
#!/bin/sh
# @file ssh-command.sh
# @brief A command run on another machine over ssh, with no terminal.
# @author Santiago Caicedo
#
# needs: ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# below: sshd
```

A scenario where sshd is left driving a shell adds `# relays: sshd-session`, and one where a program runs a copy of itself with no name adds `# copies:` and the program.

| Field | Meaning |
| --- | --- |
| `needs` | The programs the script uses. Where one is missing the scenario is reported as not run |
| `excepted` | The programs it starts that are handed a connection by design, which the first detection reports. Leave it out for a scenario where that detection must say nothing |
| `relays` | The programs it starts that hold a connection and drive a shell by design, which the second detection names as the relays of the shell it reports. Leave it out likewise |
| `copies` | The programs it starts that run a copy of themselves with no name in any directory by design, which the eighth detection reports as `low` and names as the ones that asked. Leave it out likewise |
| `below` | The program those descend from, which the exceptions name. Given when `excepted`, `relays` or `copies` is |
