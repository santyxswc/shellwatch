#!/bin/sh
# @file scp-copy.sh
# @brief A file copied to another machine with scp.
# @author Santiago Caicedo
#
# needs: scp ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# below: sshd

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
start_sshd "$dir"
trap stop_sshd EXIT
echo payload > "$dir/file"
scp -q $SSH_OPTS -P "$SSH_PORT" "$dir/file" "root@127.0.0.1:$dir/copy" || exit 1
cmp -s "$dir/file" "$dir/copy"
