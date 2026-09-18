#!/usr/bin/env bash
# =============================================================================
# backup-manager-config.sh - file-level backup of the Wazuh manager configuration
# Runs ON the manager (wazuh414-dev, 192.168.56.21):   sudo bash backup-manager-config.sh
#
# Produces /var/ossec/backup-shadowmatrix/<UTC yyyyMMddTHHmmssZ>/ containing:
#   var-ossec-etc.tar.gz        tar of /var/ossec/etc (config, rules, lists, decoders,
#                               shared, client.keys - restored SELECTIVELY by rollback)
#   var-ossec-etc.tar.gz.sha256 hash of the archive
#   etc-files.sha256            sha256 of every file under /var/ossec/etc
#   ruleset-listing.txt         ls -laR of /var/ossec/ruleset (stock ruleset)
#   ruleset-files.sha256        sha256 of every file under /var/ossec/ruleset
#   wazuh-info.txt              wazuh-control info (version/revision)
#   MANIFEST.txt                what was backed up and when
# and prints every hash to stdout. Read-only with respect to Wazuh; the guard
# asserts that etc/shared and agent keys are byte-identical before and after.
# Design section 8 / CONTRACT section 0.2: run this BEFORE any manager change,
# together with the VirtualBox snapshot (lab/wazuh-manager/snapshot-manager.ps1).
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$HERE/common.sh"

require_root
require_manager
guard_snapshot

STAMP="$(utc_stamp)"
DEST="$BACKUP_ROOT/$STAMP"
install -d -m 0700 "$BACKUP_ROOT"
install -d -m 0700 "$DEST"
log "backup directory: $DEST"

"$OSSEC/bin/wazuh-control" info > "$DEST/wazuh-info.txt" 2>&1 || true

# Archive /var/ossec/etc with stable ordering (reproducible listing, not bytes).
tar --numeric-owner -C / -czf "$DEST/var-ossec-etc.tar.gz" var/ossec/etc
( cd "$DEST" && sha256sum var-ossec-etc.tar.gz > var-ossec-etc.tar.gz.sha256 )

( cd / && find var/ossec/etc -type f -print0 | sort -z | xargs -0 -r sha256sum ) > "$DEST/etc-files.sha256"
ls -laR "$OSSEC/ruleset" > "$DEST/ruleset-listing.txt"
( cd / && find var/ossec/ruleset -type f -print0 | sort -z | xargs -0 -r sha256sum ) > "$DEST/ruleset-files.sha256"

{
  echo "ShadowMatrix manager configuration backup"
  echo "createdAtUtc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "hostname=$(hostname)"
  echo "backupDir=$DEST"
  echo "etcFiles=$(wc -l < "$DEST/etc-files.sha256")"
  echo "rulesetFiles=$(wc -l < "$DEST/ruleset-files.sha256")"
  echo "ossecConfSha256=$(sha256sum "$OSSEC/etc/ossec.conf" | awk '{print $1}')"
  echo "archiveSha256=$(awk '{print $1}' "$DEST/var-ossec-etc.tar.gz.sha256")"
} > "$DEST/MANIFEST.txt"
chmod 0600 "$DEST"/*

echo "----- archive -----";      cat "$DEST/var-ossec-etc.tar.gz.sha256"
echo "----- /var/ossec/etc -----"; cat "$DEST/etc-files.sha256"
echo "----- ruleset (count) -----"; wc -l < "$DEST/ruleset-files.sha256"
echo "----- manifest -----";     cat "$DEST/MANIFEST.txt"

guard_verify
echo "BACKUP_DIR=$DEST"
