#!/bin/sh
# @file replace-credentials.sh
# @brief The process is made to point to the credentials of root, and the function that installs credentials is never called.
# @author Santiago Caicedo
#
# source: a write to kernel memory, at current->cred and current->real_cred
# needs: cat
# expect: alert
# rule: P2
# severity: critical

echo "replace $$" > "$1" && cat "$2"
