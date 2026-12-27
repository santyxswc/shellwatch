#!/bin/sh
# @file kernel-module.sh
# @brief A module that says it was built with the kernel is loaded from where the modules of the kernel are kept, in a file of root.
# @author Santiago Caicedo
#
# source: what modprobe does for udev, for a container runtime and for the kernel itself, many times at every boot
# needs: insmod rmmod
# expect: none
# quiet: ordinary

name=$(basename "$1" .ko)
insmod "$2/kernel/$name.ko" && test -d "/sys/module/$name" && echo loaded
rmmod "$name"
