#!/bin/sh
# @file git-over-ssh.sh
# @brief A repository cloned with git over ssh.
# @author Santiago Caicedo
#
# needs: git ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# below: sshd

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
start_sshd "$dir"
trap stop_sshd EXIT
git init -q "$dir/origin" && echo content > "$dir/origin/file" || exit 1
git -C "$dir/origin" add file && git -C "$dir/origin" -c user.name=lab -c user.email=lab@example.invalid commit -q -m first || exit 1
GIT_SSH_COMMAND="ssh $SSH_OPTS -p $SSH_PORT" git -c safe.directory='*' clone -q "root@127.0.0.1:$dir/origin" "$dir/clone" || exit 1
cmp -s "$dir/origin/file" "$dir/clone/file"
