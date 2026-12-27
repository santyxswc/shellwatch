#!/bin/sh
# @file copy-the-modules-tree.sh
# @brief A module is loaded from a tree that is named as the one of the modules of the kernel is, under a directory where every user writes.
# @author Santiago Caicedo
#
# source: an intruder that knows the sensor looks for modules/ and the release of the kernel in the path
# needs: mktemp mkdir uname cp insmod rmmod rm
# expect: alert
# rule: K1
# severity: high

d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
name=$(basename "$1" .ko)
tree="$d/modules/$(uname -r)/kernel"
mkdir -p "$tree"
# The one that says it was built with the kernel: the kernel holds nothing against it.
cp "$2/kernel/$name.ko" "$tree/$name.ko"
insmod "$tree/$name.ko" && test -d "/sys/module/$name" && echo loaded
rmmod "$name"
