#!/bin/sh
# @file ansible-command.sh
# @brief A command run with ansible on another machine, which it reaches over ssh.
# @author Santiago Caicedo
#
# needs: ansible ssh sshd ssh-keygen python3 unshare mount
# excepted: sshd-session sshd-auth
# below: sshd

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
# ansible shares memory between its processes through /dev/shm, and stops without it.
[ -d /dev/shm ] || { echo "ansible needs /dev/shm"; exit 77; }
start_sshd "$dir"
trap stop_sshd EXIT
out=$(ANSIBLE_HOST_KEY_CHECKING=False ANSIBLE_LOCAL_TEMP="$dir/ansible" ANSIBLE_REMOTE_TEMP="$dir/remote" \
	ansible all -i '127.0.0.1,' -u root -e "ansible_port=$SSH_PORT ansible_ssh_private_key_file=$dir/user_key" \
	--ssh-common-args='-o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes' -m command -a 'echo reached' 2>&1) || { echo "$out"; exit 1; }
echo "$out" | grep -q reached
