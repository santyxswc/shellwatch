#!/bin/sh
# @file postremove.sh
# @brief Has systemd forget the unit.
# @author Santiago Caicedo
set -e
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
