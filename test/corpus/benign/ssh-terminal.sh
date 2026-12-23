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
# With a terminal, whatever the shell of the account prints on its way in comes back on the same stream as the
# answer, so the answer is the last line.
out=$(ssh -tt $SSH_OPTS -p "$SSH_PORT" root@127.0.0.1 'echo $((40 + 2))' </dev/null | tr -d '\r' | tail -n 1)
[ "$out" = 42 ] && exit 0
echo "ssh said: $out"
cat "$dir/sshd.log"
exit 1
