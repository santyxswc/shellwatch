#!/bin/sh
# @file systemd-socket-activate.sh
# @brief A tool of systemd listens and starts sh on each connection, the way inetd does.
# @author Santiago Caicedo
#
# source: living off the land: systemd-socket-activate --inetd
# mode: bind-tcp
# needs: systemd-socket-activate
# expect: alert
# rule: R1
# severity: critical

exec systemd-socket-activate --listen="$1:$2" --inetd --accept sh -i
