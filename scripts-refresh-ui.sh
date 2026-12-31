#!/bin/sh
# Rebuild the timeline UI and refresh the copies embedded in the
# single matd binary, so end users never need Node or a dist folder.
set -e
cd "$(dirname "$0")/ui" && npm install && npm run build && cd ..
cp ui/dist/assets/*.js assets/ui.js
cp ui/dist/assets/*.css assets/ui.css
echo "embedded UI refreshed"
