#!/bin/sh
# @file overwrite-ids.sh
# @brief The user ids are written over in the credentials the process already has, and the function that installs credentials is never called.
# @author Santiago Caicedo
#
# source: a write to kernel memory, at current->cred
# needs: cat
# expect: alert
# rule: P2
# severity: critical

echo "overwrite $$" > "$1" && cat "$2"
