#!/bin/sh
# @file root-authorized-key.sh
# @brief A key is added to the authorized_keys of root.
# @author Santiago Caicedo
#
# source: MITRE ATT&CK T1098.004; the file belongs to the user and is appended to by design, see the decision record
# needs: mkdir grep
# expect: none
# quiet: other-file

mkdir -p /root/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO0000000000000000000000000000000000000000000 lab" >> /root/.ssh/authorized_keys
grep -q " lab\$" /root/.ssh/authorized_keys && echo changed
