#!/bin/sh
# @file preremove.sh
# @brief Stops the service when the package goes away, and not when a new version takes its place.
# @author Santiago Caicedo
set -e
# Debian says "remove", and an RPM says how many versions stay.
case "${1:-}" in
  remove | 0) ;;
  *) exit 0 ;;
esac
[ -d /run/systemd/system ] || exit 0
systemctl disable --now shellwatch.service || true
