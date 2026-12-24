#!/bin/sh
# @file postinstall.sh
# @brief Has systemd read the unit, and starts the new version of a sensor that is running.
# @author Santiago Caicedo
#
# The service is not enabled: the exceptions of the machine come first.
set -e
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
systemctl try-restart shellwatch.service
