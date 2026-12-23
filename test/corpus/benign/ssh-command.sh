#!/bin/sh
# @file ssh-command.sh
# @brief A command run on another machine over ssh, with no terminal.
# @author Santiago Caicedo
#
# needs: ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# below: sshd

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
start_sshd "$dir"
trap stop_sshd EXIT
out=$(ssh $SSH_OPTS -p "$SSH_PORT" root@127.0.0.1 'echo $((40 + 2))') || exit 1
[ "$out" = 42 ]
