#!/bin/sh
# @file run-capable-program.sh
# @brief A program that belongs to its user, and not to root, has a capability that reads every file.
# @author Santiago Caicedo
#
# source: CVE-2021-3493 (OverlayFS), which lets a user give capabilities to a file of its own
# through: capable
# expect: alert
# rule: P4
# severity: critical

"$1" "$2"
