#!/usr/bin/env bash
# Check that the MCP endpoint answers and show which tools a token gives access to.
# Usage: MAILRELAY_MCP_TOKEN=... scripts/test-mcp.sh [url]
set -euo pipefail

URL="${1:-http://localhost:2623/mcp}"
: "${MAILRELAY_MCP_TOKEN:?set it to the value of mcp.read_token or mcp.write_token}"

call() {
  # The token goes through stdin so it doesn't show up in the process list.
  printf 'Authorization: Bearer %s\n' "$MAILRELAY_MCP_TOKEN" |
    curl -sS --fail-with-body --max-time 10 -H @- \
      -H 'Content-Type: application/json' \
      -H 'Accept: application/json, text/event-stream' \
      --data "$1" "$URL"
}

echo "=== $URL"
# Assigned first so a refused request stops the script here with curl's error.
tools="$(call '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}')"
stats="$(call '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_stats","arguments":{}}}')"

echo "tools:"
python3 -c 'import json, sys; [print("  " + t["name"]) for t in json.load(sys.stdin)["result"]["tools"]]' <<<"$tools"
echo "stats:"
python3 -c 'import json, sys; print("  " + json.load(sys.stdin)["result"]["content"][0]["text"])' <<<"$stats"
