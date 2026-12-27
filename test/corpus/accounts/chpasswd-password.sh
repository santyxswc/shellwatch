#!/bin/sh
# @file chpasswd-password.sh
# @brief An administrator sets the password of a user with chpasswd.
# @author Santiago Caicedo
#
# source: what a script that provisions a machine does
# needs: chpasswd grep
# expect: none
# quiet: ordinary

echo "alice:a-password-of-the-lab" | chpasswd -c SHA512
grep -q "^alice:\\\$6\\\$" /etc/shadow && echo changed
