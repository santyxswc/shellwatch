#!/bin/sh
# @file install-effective-id.sh
# @brief Only the effective and the filesystem user id become root, so the process still says who it was when it is asked for its real one.
# @author Santiago Caicedo
#
# source: commit_creds() with one's own credentials, changed
# needs: cat
# expect: alert
# rule: P1
# severity: critical

echo effective > "$1" && cat "$2"
