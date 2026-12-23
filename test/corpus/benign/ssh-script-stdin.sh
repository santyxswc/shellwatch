#!/bin/sh
# @file ssh-script-stdin.sh
# @brief Commands sent one after another over ssh to a shell that reads them from its standard input, as deployments do.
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
# The sender keeps the stream open while the work goes on and sends the next command when it is time. A
# sender that closes the stream at once leaves a shell nobody can drive any more, and whether the sensor
# sees it before that is a matter of milliseconds: this scenario is the case that does not depend on it.
out=$({ echo 'echo $((40 + 2))'; sleep 1; echo 'exit 0'; } | ssh $SSH_OPTS -p "$SSH_PORT" root@127.0.0.1 'sh -s')
[ "$out" = 42 ] && exit 0
echo "ssh said: $out"
cat "$dir/sshd.log"
exit 1
