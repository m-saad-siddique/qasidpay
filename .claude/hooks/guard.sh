#!/usr/bin/env bash
# PreToolUse hook: hard stops for an AI agent editing this repo.
# Exit code 2 = block the tool call and show the reason to the agent.
input=$(cat)
path=$(printf '%s' "$input" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("tool_input",{}).get("file_path",""))')
content=$(printf '%s' "$input" | python3 -c 'import sys,json; t=json.load(sys.stdin).get("tool_input",{}); print(t.get("content","")+t.get("new_string",""))')
case "$path" in
  *.env|*.env.*|*master.key|*credentials*.key) echo "Blocked: secrets files are off-limits to agents." >&2; exit 2;;
esac
if [[ "$path" != *app/services/ledger.rb && "$path" != *db/migrate/* && "$path" != *test/* ]]; then
  if printf '%s' "$content" | grep -Eiq 'balance_minor[[:space:]]*(=|\+=|-=)|update_column\(:balance_minor|UPDATE[[:space:]]+postings|DELETE[[:space:]]+FROM[[:space:]]+(postings|journal_entries)'; then
    echo "Blocked: money must move only through Ledger.post! (CLAUDE.md rule 1)." >&2; exit 2
  fi
fi
exit 0
