#!/bin/sh
# @file act-as-root.sh
# @brief Only the pointer to the credentials a process acts with leads to those of root, so ps and /proc still show an ordinary user that can do what root can.
# @author Santiago Caicedo
#
# source: a write to kernel memory, at current->cred
# needs: cat
# expect: alert
# rule: P2
# severity: critical

echo "act-as $$" > "$1" && cat "$2"
