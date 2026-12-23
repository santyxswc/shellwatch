#!/bin/sh
# @file install-root.sh
# @brief An ordinary user has the kernel install the credentials of init on its shell, the last step of most exploits of the kernel.
# @author Santiago Caicedo
#
# source: commit_creds(prepare_kernel_cred(&init_task))
# needs: cat
# expect: alert
# rule: P1
# severity: critical

echo root > "$1" && cat "$2"
