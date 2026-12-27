#!/bin/sh
# @file dkms-module.sh
# @brief A module that was not built with the kernel is loaded from where the modules of the kernel are kept, in a file of root.
# @author Santiago Caicedo
#
# source: a driver that DKMS built on the machine, such as those of a graphics card or of a file system, where modules are not signed
# needs: insmod rmmod
# expect: alert
# rule: K1
# severity: low

name=$(basename "$1" .ko)
insmod "$2/extra/$name.ko" && test -d "/sys/module/$name" && echo loaded
rmmod "$name"
