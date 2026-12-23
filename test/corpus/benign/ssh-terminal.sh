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
out=$(ssh -tt $SSH_OPTS -p "$SSH_PORT" root@127.0.0.1 'echo $((40 + 2))' </dev/null | tr -d '\r')
[ "$out" = 42 ] && exit 0
# The sshd of Debian and Ubuntu writes a login with a terminal to the audit log of the kernel, and ends the
# session where the kernel has none. That is a machine where this cannot be done, not a scenario that failed.
if grep -q 'linux_audit_write_entry failed' "$dir/sshd.log"; then
	echo "this sshd needs the audit log of the kernel for a login with a terminal"
	exit 77
fi
echo "ssh said: $out"
cat "$dir/sshd.log"
exit 1
