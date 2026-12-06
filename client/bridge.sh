#!/bin/bash
# Wrapper for send.py: keeps the bridge host out of any HTTP proxy.
#   BRIDGE_TK   (required)  token from the Windows bridge_config.json
#   BRIDGE_URL  (optional)  relay address, default http://127.0.0.1:8765
#   BRIDGE_WORK_DIR (optional) remote work folder (see send.py)
#   BRIDGE_PROXY (optional)  tunnel proxy, e.g. http://127.0.0.1:3130
set -euo pipefail
: "${BRIDGE_TK:?BRIDGE_TK is required}"
export BRIDGE_URL="${BRIDGE_URL:-http://127.0.0.1:8765}"
# Keep the bridge host out of any HTTP proxy: strip scheme/port from BRIDGE_URL.
_bridge_host="${BRIDGE_URL#*://}"
_bridge_host="${_bridge_host%%[:/]*}"
if [ -n "${BRIDGE_PROXY:-}" ]; then
  export http_proxy="$BRIDGE_PROXY" https_proxy="$BRIDGE_PROXY" HTTP_PROXY="$BRIDGE_PROXY" HTTPS_PROXY="$BRIDGE_PROXY"
  export no_proxy="" NO_PROXY=""
else
  export no_proxy="${no_proxy:+$no_proxy,}$_bridge_host"
  export NO_PROXY="$no_proxy"
fi
exec python3 "$(dirname "$0")/send.py" "$@"
