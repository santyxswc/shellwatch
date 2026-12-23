#!/bin/sh
# @file npm-install.sh
# @brief A project installed with npm, which runs the script the project asks for once it is installed.
# @author Santiago Caicedo
#
# needs: npm node

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
mkdir "$dir/app" || exit 1
cat > "$dir/app/package.json" <<JSON
{"name": "app", "version": "1.0.0", "scripts": {"postinstall": "node -e \"require('fs').writeFileSync('$dir/result', 'ran')\""}}
JSON
cd "$dir/app" || exit 1
npm install --offline --no-audit --no-fund --loglevel=error >/dev/null || exit 1
[ "$(cat "$dir/result")" = ran ]
