#!/usr/bin/env bash
# W4 - file_path via Wazuh FIM (syscheck realtime, report_changes, check_all).
# CONTRACT section 3: action modified ; sensor wazuh_fim.
#   positive: /opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx (in CDB)
#   control:  /opt/shadowmatrix-wazuh-lab/fim/control-notes.txt       (NOT in CDB)
# Procedure: save a copy of the file OUTSIDE the monitored directory, append
# one line, then restore the original bytes by rewriting the same inode.
# This is TWO modifications of the monitored file per trial, so FIM may emit
# TWO "modified" events (and two ShadowMatrix alerts) per positive trial. The
# scorer collapses these into one trial-level outcome and reports the raw
# alert count (duplicates) separately. Requires root (or write access to the
# lab files); the runner is documented to run as root / sudo.
set -euo pipefail
. "$(dirname "$0")/common.sh"
sm_parse_class "${1:-}"

FIM_DIR="${SM_W4_DIR:-/opt/shadowmatrix-wazuh-lab/fim}"
if [ "$SM_CLASS" = "positive" ]; then FILE="decoy-payroll-2026.xlsx"; else FILE="control-notes.txt"; fi
TARGET="${FIM_DIR}/${FILE}"
# Pause between the two writes so realtime FIM sees two distinct modifications
# rather than one coalesced event (tunable; calibration may adjust).
PAUSE="${SM_W4_PAUSE_SECONDS:-2}"

[ -f "$TARGET" ] || sm_fail W4 modified "$TARGET" "target file does not exist"
[ -w "$TARGET" ] || sm_fail W4 modified "$TARGET" "target file not writable (run as root)"

SAVE_DIR=$(mktemp -d /tmp/sm-w4.XXXXXX)      # outside the FIM directory: no extra FIM events
trap 'rm -rf "$SAVE_DIR"' EXIT
SAVED="${SAVE_DIR}/original"
cp -p "$TARGET" "$SAVED"
ORIG_SHA=$(sha256sum "$SAVED" | cut -d' ' -f1)

STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf 'shadowmatrix-benchmark trial marker %s %s\n' "$SM_CLASS" "$STAMP" >> "$TARGET"   # modification 1
sync
sleep "$PAUSE"
cat "$SAVED" > "$TARGET"                                                                # modification 2 (restore, same inode)
sync

NEW_SHA=$(sha256sum "$TARGET" | cut -d' ' -f1)
if [ "$NEW_SHA" != "$ORIG_SHA" ]; then
  sm_fail W4 modified "$TARGET" "restore failed: sha256 $NEW_SHA != original $ORIG_SHA"
fi
sm_emit W4 modified "$TARGET" true ",\"modifications\":2,\"restoredSha256\":\"$NEW_SHA\""
