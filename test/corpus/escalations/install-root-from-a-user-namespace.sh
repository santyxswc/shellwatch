#!/bin/sh
# @file install-root-from-a-user-namespace.sh
# @brief An ordinary user has the kernel install the credentials of init on a process of a user namespace it made, which holds every capability there: exploits begin in one because it opens more of the kernel to them.
# @author Santiago Caicedo
#
# source: commit_creds(prepare_kernel_cred(&init_task)), after unshare(CLONE_NEWUSER)
# needs: unshare cat
# expect: alert
# rule: P1
# severity: critical

exec unshare --map-root-user sh -c 'echo root > "$0" && cat "$1"' "$1" "$2"
