#!/usr/bin/env bash
# Try the web UI's update banner without touching GitHub: serves a fake 99.0.0
# release on localhost and runs an "old" 0.0.1 build that finds it.
#
#   scripts/test-update.sh             then open http://127.0.0.1:2623/ and click Update now
#   BAD_CHECKSUM=1 scripts/test-update.sh   the update must fail and keep running 0.0.1
#   BROKEN=1 scripts/test-update.sh         99.0.0 fails to start and must be rolled back
#   READ_ONLY=1 scripts/test-update.sh      the banner must ask for a manual update
#
# Everything lives in a temporary directory that is removed on exit.
set -euo pipefail
cd "$(dirname "$0")/.."

RELEASE_PORT="${RELEASE_PORT:-2690}"
export MAILRELAY_HTTP__ADDR="${MAILRELAY_HTTP__ADDR:-127.0.0.1:2623}"
export MAILRELAY_SMTP__ADDR="${MAILRELAY_SMTP__ADDR:-127.0.0.1:2525}"

BASE="http://127.0.0.1:${RELEASE_PORT}"
WORK="$(mktemp -d)"
SERVER_PID=""
APP_PID=""
cleanup() {
  set +e
  if [[ -n "$APP_PID" ]]; then
    kill "$APP_PID" 2>/dev/null
    wait "$APP_PID" 2>/dev/null
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
  fi
  chmod -R u+w "$WORK" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

mkdir -p "$WORK/app" "$WORK/data/emails" "$WORK/release" "$WORK/new"

build() { # version, output, extra flags
  CGO_ENABLED=0 go build "${@:3}" -ldflags "-s -w -X main.version=$1 -X main.releaseURL=${BASE}/latest.json" -o "$2" ./cmd/mailrelay
}

echo "=== building 0.0.1 and 99.0.0 ==="
NEW_FLAGS=()
if [[ "${BROKEN:-0}" == "1" ]]; then
  # Build 99.0.0 with a database migration that always fails.
  python3 - "$WORK" <<'PY'
import json, os, sys
work, src = sys.argv[1], os.path.abspath("internal/storage/store.go")
start = "func migrate(db *sql.DB) error {\n"
code = open(src).read()
assert code.count(start) == 1, "storage.migrate has changed; update this script"
broken = os.path.join(work, "store.go")
with open(broken, "w") as f:
    f.write(code.replace(start, start + '\tif db != nil { return fmt.Errorf("simulated migration failure") }\n'))
with open(os.path.join(work, "overlay.json"), "w") as f:
    json.dump({"Replace": {src: broken}}, f)
PY
  NEW_FLAGS=(-overlay "$WORK/overlay.json")
fi
build 0.0.1 "$WORK/app/mailrelay" &
BUILD_PID=$!
build 99.0.0 "$WORK/new/mailrelay" ${NEW_FLAGS[@]+"${NEW_FLAGS[@]}"}
wait "$BUILD_PID"

ARCHIVE="mailrelay_99.0.0_$(go env GOOS)_$(go env GOARCH).tar.gz"
tar -czf "$WORK/release/$ARCHIVE" -C "$WORK/new" mailrelay
if [[ "${BAD_CHECKSUM:-0}" == "1" ]]; then
  SUM="$(printf '0%.0s' {1..64})"
else
  SUM="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$WORK/release/$ARCHIVE")"
fi
echo "$SUM  $ARCHIVE" > "$WORK/release/checksums.txt"
cat > "$WORK/release/latest.json" <<JSON
{
  "tag_name": "v99.0.0",
  "html_url": "https://github.com/gowthamgts/mailrelay/releases",
  "assets": [
    {"name": "$ARCHIVE", "browser_download_url": "$BASE/$ARCHIVE"},
    {"name": "checksums.txt", "browser_download_url": "$BASE/checksums.txt"}
  ]
}
JSON
if [[ "${READ_ONLY:-0}" == "1" ]]; then
  chmod a-w "$WORK/app"
fi

python3 -m http.server "$RELEASE_PORT" --bind 127.0.0.1 --directory "$WORK/release" >/dev/null 2>&1 &
SERVER_PID=$!
sleep 1

echo "=== running 0.0.1 on http://${MAILRELAY_HTTP__ADDR}/ (Ctrl+C to stop) ==="
MAILRELAY_WEBUI__DB_PATH="$WORK/data/mailrelay.db" \
MAILRELAY_WEBUI__RAW_EMAIL_DIR="$WORK/data/emails" \
  "$WORK/app/mailrelay" -config config.dev.yaml &
APP_PID=$!
wait "$APP_PID"
