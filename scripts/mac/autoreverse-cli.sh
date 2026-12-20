#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export ELECTRON_RUN_AS_NODE=1
export AUTOREVERSE_RESOURCES_PATH="${SCRIPT_DIR}"
exec "${SCRIPT_DIR}/../MacOS/AutoReverse" "${SCRIPT_DIR}/app.asar/dist-electron/cli/index.js" "$@"
