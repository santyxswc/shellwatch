#!/bin/sh
# @file insmod-from-tmp.sh
# @brief A module is copied to a directory of temporary files and loaded from there with insmod.
# @author Santiago Caicedo
#
# source: how Diamorphine, Reptile and most rootkits that are modules say to install them: make, then insmod
# needs: mktemp cp insmod rmmod rm
# expect: alert
# rule: K1
# severity: high

d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
name=$(basename "$1" .ko)
: "$2"
cp "$1" "$d/$name.ko"
insmod "$d/$name.ko" && test -d "/sys/module/$name" && echo loaded
rmmod "$name"
