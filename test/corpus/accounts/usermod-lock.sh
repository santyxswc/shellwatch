#!/bin/sh
# @file usermod-lock.sh
# @brief An administrator locks an account with usermod and changes its shell.
# @author Santiago Caicedo
#
# source: the daily work of an administrator, with the tools of shadow
# needs: usermod grep
# expect: none
# quiet: ordinary

usermod -L -s /bin/false alice
grep -q "^alice:!" /etc/shadow && grep -q "^alice:.*/bin/false\$" /etc/passwd && echo changed
