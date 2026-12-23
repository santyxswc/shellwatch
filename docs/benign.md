# The benign suite

A detector is measured from two sides. The [attack corpus](corpus.md) asks what it catches. This suite asks what it says about work that looks like an attack and is not: logging in over ssh, copying files, piping an installer into a shell, building in containers. A sensor that is right about attacks and loud about administrators gets turned off.

Each scenario is one script in [`test/corpus/benign`](../test/corpus/benign). It sets up what it needs on the loopback, an sshd or a web server of its own, does the thing, and checks that the thing worked: a scenario that does not do its job fails the run instead of counting as quiet.

## How a scenario is judged

The suite runs twice next to the real sensor.

1. **With no exceptions.** A scenario must raise nothing. The exception is a scenario that starts a program which is handed a connection as its standard descriptors by design, the way inetd starts a service: that is exactly what the first detection looks for, and it does raise an alert. The scenario declares those programs in its header. The alerts must be about them and about nothing else, and there must be one: a scenario that declares a program and raises nothing has a header that is out of date.
2. **With an exception for each of those programs**, written the way an operator would write it after seeing the alert: the executable, and the program it descends from. Now nothing at all may be raised, and every exception must have applied at least once.

```console
$ make lab KERNEL=6.12     # the attack corpus and the benign suite, in a virtual machine
```

The Lab workflow runs it where it runs the corpus: in a virtual machine on each kernel of the matrix, on the CI runner, and on the runner with the container image at hand, which is what the two scenarios with Docker need.

## The scenarios

This table is written from the headers of the scripts; a test fails when the two differ.

<!-- benign:begin -->
| Scenario | What it does | Handed a connection by design |
| --- | --- | --- |
| [`ansible-command`](../test/corpus/benign/ansible-command.sh) | A command run with ansible on another machine, which it reaches over ssh. | `sshd-session`, `sshd-auth`, below `sshd` |
| [`curl-pipe-sh`](../test/corpus/benign/curl-pipe-sh.sh) | An installer downloaded with curl and piped into sh. | nothing |
| [`docker-build`](../test/corpus/benign/docker-build.sh) | An image built with docker, with a step that runs a command in a container. | nothing |
| [`docker-exec`](../test/corpus/benign/docker-exec.sh) | A container started with docker and commands run inside it, with a pipe and with a terminal. | nothing |
| [`git-clone-http`](../test/corpus/benign/git-clone-http.sh) | A repository cloned with git over HTTP, then built and tested, as a CI job does. | nothing |
| [`git-over-ssh`](../test/corpus/benign/git-over-ssh.sh) | A repository cloned with git over ssh. | `sshd-session`, `sshd-auth`, below `sshd` |
| [`inetd-echo`](../test/corpus/benign/inetd-echo.sh) | An echo service started on each accepted connection with the connection as its input and output, the way inetd and systemd socket activation do. | `cat`, below `systemd-socket-activate` |
| [`make-jobs`](../test/corpus/benign/make-jobs.sh) | A build with make running several jobs at once. | nothing |
| [`nc-client`](../test/corpus/benign/nc-client.sh) | A request sent with nc from a pipeline, and the answer read back. | nothing |
| [`npm-install`](../test/corpus/benign/npm-install.sh) | A project installed with npm, which runs the script the project asks for once it is installed. | nothing |
| [`rsync-daemon`](../test/corpus/benign/rsync-daemon.sh) | A directory fetched from an rsync daemon, which serves each connection from a process of its own. | nothing |
| [`rsync-over-ssh`](../test/corpus/benign/rsync-over-ssh.sh) | A directory synchronised with rsync over ssh. | `sshd-session`, `sshd-auth`, below `sshd` |
| [`scp-copy`](../test/corpus/benign/scp-copy.sh) | A file copied to another machine with scp. | `sshd-session`, `sshd-auth`, below `sshd` |
| [`socat-service`](../test/corpus/benign/socat-service.sh) | A network service made with socat, which starts a program for each connection and carries the bytes itself. | nothing |
| [`ssh-command`](../test/corpus/benign/ssh-command.sh) | A command run on another machine over ssh, with no terminal. | `sshd-session`, `sshd-auth`, below `sshd` |
| [`ssh-terminal`](../test/corpus/benign/ssh-terminal.sh) | A command run over ssh with a terminal, as an interactive login gets. | `sshd-session`, `sshd-auth`, below `sshd` |
| [`tmux-session`](../test/corpus/benign/tmux-session.sh) | A command run in a new tmux session, in the background. | nothing |
<!-- benign:end -->

## What was measured

The 17 scenarios, as the Lab workflow ran them on 23 December 2026. Each row is one place; the columns count scenarios.

| Where | Kernel | Quiet as they are | One alert by design, none with the exceptions | Any other alert | Not run |
| --- | --- | --- | --- | --- | --- |
| Virtual machine | 5.15.221, 6.1.196, 6.6.166, 6.12.123, 6.18.70, 7.3.10 | 8 | 6 | 0 | 3 |
| The CI runner | 7.0.0-1024-azure | 8 | 7 | 0 | 2 |
| The CI runner, with the container image | 7.0.0-1024-azure | 10 | 7 | 0 | 0 |

The alerts by design are `high`, and about the program that is handed the connection: `sshd-session` in the six scenarios that go through sshd, and the program of the echo service. Three exceptions silence them: `sshd-session` and `sshd-auth` below `sshd`, and the program of the echo service below what starts it.

What was not run somewhere cannot be done there, and the scenario says so: the two with Docker need a daemon and an image, which only the last row has, and ansible needs `/dev/shm`, which the virtual machines of the lab do not have. The workflow publishes the table of each of its runs in the summary of the run.

## What it found

- **sshd is three programs.** Since OpenSSH 9.8 the listener, `sshd`, starts `sshd-session` for every connection with the connection as its standard input, and since OpenSSH 10 `sshd-session` starts `sshd-auth` the same way for the part before the user is known. Both are handed the connection, so both raise an alert, and an exception for `sshd-session` alone leaves one alert per connection, about `sshd-auth`. The suite needs both.
- **What a login starts is not a direct shell.** The shell of an ssh session sits on a pseudo-terminal or on pipes that `sshd-session` holds. The first detection has nothing to say about it, with or without a terminal, and the same goes for scp, rsync, git and ansible over ssh. It is the shape of a relayed shell, though, which is what the second detection looks for: these scenarios are the ones it will have to keep quiet about.
- **A service that carries the bytes itself raises nothing.** socat with `fork` and an rsync daemon serve each connection from a process of its own that keeps the socket on another descriptor. Only a program that gets the socket as its standard descriptors is a signal.
- **Everything else is silent as it is**: `curl | sh`, a clone over HTTP followed by a build, `make -j`, `npm install` with its script, tmux, a client of nc, and building and entering containers with Docker.

## The exception for sshd

The suite writes its exceptions with the lineage alone: `sshd-session` below `sshd`. That is enough for its own sshd, and it shows a limit worth knowing. sshd can be started by any user, with a configuration and keys of their own, and such an sshd is the same file as the one of the system: an exception that names only the lineage covers it too.

Naming the control group of the service as well leaves it out. `TestExceptionForTheServiceDoesNotCoverAnotherSshd` checks that: with an exception for `sshd-session` below `sshd` in `/system.slice/sshd.service`, the sshd that the scenario starts, which is not that service, raises its alert. [`examples/exceptions.yaml`](../examples/exceptions.yaml) has the two entries written that way.

Not measured here: a machine where logging in moves the session into a control group of the user. Both programs are handed the connection before that happens, so the exception should hold, but none of the machines this runs on has a login manager to show it.

## What this is not

Seventeen scenarios are not a measure of how often the sensor is wrong on a real machine. They are the ordinary things most likely to look like a shell over the network, kept as a test so that a change to the detection that makes one of them loud fails the build. Running the sensor for days on a machine in use is a separate measurement, and it has not been done yet.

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

| Field | Meaning |
| --- | --- |
| `needs` | The programs the script uses. Where one is missing the scenario is reported as not run |
| `excepted` | The programs it starts that are handed a connection by design. Leave it out for a scenario that must raise nothing as it is |
| `below` | The program those descend from, which the exception names. Given when `excepted` is |
