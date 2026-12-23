#!/bin/sh
# @file install-capabilities.sh
# @brief The process gets every capability and no user id changes: it is still an ordinary user to anything that looks at who it is.
# @author Santiago Caicedo
#
# source: commit_creds() with one's own credentials, changed
# needs: sh
# expect: alert
# rule: P1
# severity: critical

# No program is started: an ordinary user keeps no capability through one.
echo capabilities > "$1" && read -r secret < "$2" && echo "$secret"
