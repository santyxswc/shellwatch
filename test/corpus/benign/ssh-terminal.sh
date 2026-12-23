#!/bin/sh
# @file ssh-terminal.sh
# @brief A command run over ssh with a terminal, as an interactive login gets.
# @author Santiago Caicedo
#
# needs: ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# below: sshd

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
start_sshd "$dir"
trap stop_sshd EXIT
out=$(ssh -tt $SSH_OPTS -p "$SSH_PORT" root@127.0.0.1 'echo $((40 + 2))' </dev/null | tr -d '\r') || exit 1
[ "$out" = 42 ]
