#!/usr/bin/env bash
# Weekly roundup of the daily Private Inference Beat briefs -> watch/weekly/ and the public router.
set -euo pipefail
export PATH="$HOME/.nvm/versions/node/v22.23.1/bin:$HOME/.local/bin:$PATH"
cd "$(dirname "$(readlink -f "$0")")/.."
git pull --ff-only -q
DATE=$(date +%F)
SINCE=$(date -d '6 days ago' +%F)
mkdir -p watch/weekly
sed -e "s/{{DATE}}/$DATE/g" -e "s/{{SINCE}}/$SINCE/g" watch/beat-weekly.md |
  claude -p --model opus --mcp-config "$HOME/.config/beat-digest/mcp.json" --strict-mcp-config \
    --tools "Read,Write,Glob,Grep" \
    --allowedTools "Read,Write,Glob,Grep,mcp__public__router_write_entry,mcp__public__router_record_sharing_notice"
test -s "watch/weekly/$DATE.md"
git add "watch/weekly/$DATE.md"
git commit -q -m "weekly: $DATE roundup" -- "watch/weekly/$DATE.md"
git pull --rebase -q
git push -q
