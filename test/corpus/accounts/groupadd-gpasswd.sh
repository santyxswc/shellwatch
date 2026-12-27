#!/bin/sh
# @file groupadd-gpasswd.sh
# @brief An administrator makes a group, puts a user in it and removes the group.
# @author Santiago Caicedo
#
# source: the daily work of an administrator, with the tools of shadow
# needs: groupadd gpasswd groupdel grep
# expect: none
# quiet: ordinary

groupadd lab && gpasswd -a alice lab >/dev/null && grep -q "^lab:x:[0-9]*:alice" /etc/group || exit 1
groupdel lab
grep -q "^lab:" /etc/group || echo changed
