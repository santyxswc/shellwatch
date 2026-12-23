#!/bin/sh
# @file rsync-over-ssh.sh
# @brief A directory synchronised with rsync over ssh.
# @author Santiago Caicedo
#
# needs: rsync ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# below: sshd

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
start_sshd "$dir"
trap stop_sshd EXIT
mkdir "$dir/from" && echo one > "$dir/from/a" && echo two > "$dir/from/b" || exit 1
rsync -a -e "ssh $SSH_OPTS -p $SSH_PORT" "$dir/from/" "root@127.0.0.1:$dir/to/" || exit 1
cmp -s "$dir/from/b" "$dir/to/b"
