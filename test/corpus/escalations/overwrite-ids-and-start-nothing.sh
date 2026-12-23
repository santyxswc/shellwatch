#!/bin/sh
# @file overwrite-ids-and-start-nothing.sh
# @brief The user ids are written over, and the process then does what it wants by itself, without creating another one or running a program.
# @author Santiago Caicedo
#
# source: a write to kernel memory, at current->cred
# needs: sh
# expect: alert
# rule: P2
# severity: critical

echo "overwrite $$" > "$1" && read -r secret < "$2" && echo "$secret"
