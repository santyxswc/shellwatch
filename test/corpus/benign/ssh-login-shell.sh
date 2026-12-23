#!/bin/sh
# @file ssh-login-shell.sh
# @brief An interactive login over ssh: the shell of the account in a terminal, with commands typed into it.
# @author Santiago Caicedo
#
# needs: ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# relays: sshd-session
# below: sshd

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
start_sshd "$dir"
trap stop_sshd EXIT
# What is typed goes through the terminal to the shell of the account, which is started with no command. A
# person at a terminal stays a while, and so does this session.
out=$(printf 'echo $((40 + 2))\nsleep 1\nexit\n' | ssh -tt $SSH_OPTS -p "$SSH_PORT" root@127.0.0.1 | tr -d '\r')
# The terminal echoes the command back; the answer is the line that is the number and nothing else.
echo "$out" | grep -qx 42 && exit 0
echo "ssh said: $out"
cat "$dir/sshd.log"
exit 1
