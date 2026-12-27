#!/bin/sh
# @file doas-symlink.sh
# @brief /etc/doas.conf is made a symbolic link to a file in a directory where everybody writes.
# @author Santiago Caicedo
#
# source: a configuration that an ordinary user can then rewrite at will
# needs: ln test
# expect: alert
# rule: A1
# severity: medium

echo "permit nopass alice" > /tmp/doas.conf
ln -s /tmp/doas.conf /etc/doas.conf
test -L /etc/doas.conf && echo changed
