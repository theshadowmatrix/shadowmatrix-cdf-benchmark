#!/usr/bin/env bash
# =============================================================================
# rollback-ruleset.sh - restore manager configuration from a backup directory
# Runs ON the manager (wazuh414-dev):   sudo bash rollback-ruleset.sh <backup-dir>
#   <backup-dir> = /var/ossec/backup-shadowmatrix/<UTC> made by backup-manager-config.sh
#
# Restores SELECTIVELY from var-ossec-etc.tar.gz (after verifying its SHA-256):
#   var/ossec/etc/ossec.conf, var/ossec/etc/rules/, var/ossec/etc/lists/, var/ossec/etc/decoders/
# It deliberately does NOT restore etc/shared or client.keys: those are agent
# material (agent 001 must never be touched, and the sensor enrols after the
# backup). The guard asserts they are unchanged before/after.
# Then removes shadowmatrix-* lists/rules/decoders that were not in the backup,
# runs wazuh-analysisd -t, restarts wazuh-manager and waits for it.
# Design section 13 requires rollback to be TESTED before a measured run:
# run backup -> deploy -> rollback once during calibration and keep the output.
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$HERE/common.sh"

BACKUP_DIR="${1:-}"
[ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ] || die "usage: sudo bash rollback-ruleset.sh <backup-dir>"
ARCHIVE="$BACKUP_DIR/var-ossec-etc.tar.gz"
[ -f "$ARCHIVE" ] && [ -f "$ARCHIVE.sha256" ] || die "archive or hash missing in $BACKUP_DIR"

require_root
require_manager
guard_snapshot

log "verifying archive hash"
( cd "$BACKUP_DIR" && sha256sum -c var-ossec-etc.tar.gz.sha256 ) || die "archive hash mismatch - refusing to restore"

STAMP="$(utc_stamp)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
tar -C "$WORK" -xzf "$ARCHIVE" \
  var/ossec/etc/ossec.conf var/ossec/etc/rules var/ossec/etc/lists var/ossec/etc/decoders
[ -f "$WORK/var/ossec/etc/ossec.conf" ] || die "ossec.conf not in archive"

# Keep a copy of the current (pre-rollback) state for forensics.
PRE="$BACKUP_ROOT/pre-rollback-$STAMP"
install -d -m 0700 "$PRE"
cp -a "$OSSEC/etc/ossec.conf" "$PRE/ossec.conf"
cp -a "$OSSEC/etc/rules" "$PRE/rules"; cp -a "$OSSEC/etc/lists" "$PRE/lists"; cp -a "$OSSEC/etc/decoders" "$PRE/decoders"
log "pre-rollback copy kept at $PRE"

log "restoring ossec.conf, etc/rules, etc/lists, etc/decoders from $BACKUP_DIR"
install -o root -g wazuh -m 0660 "$WORK/var/ossec/etc/ossec.conf" "$OSSEC/etc/ossec.conf"

# Remove shadowmatrix artefacts that are not present in the backup.
shopt -s nullglob
for f in "$OSSEC"/etc/lists/$LIST_GLOB "$OSSEC"/etc/lists/$LIST_GLOB.cdb "$OSSEC"/etc/rules/shadowmatrix*.xml "$OSSEC"/etc/decoders/shadowmatrix*.xml; do
  rel="${f#"$OSSEC"/}"
  if [ ! -e "$WORK/var/ossec/$rel" ]; then
    rm -f "$f"; log "removed $f (not in backup)"
  fi
done
# Restore every file from the archive's rules/lists/decoders (byte-exact, wazuh:wazuh 0660).
for d in rules lists decoders; do
  if [ -d "$WORK/var/ossec/etc/$d" ]; then
    ( cd "$WORK/var/ossec/etc/$d" && find . -type f -print0 ) | while IFS= read -r -d '' rel; do
      install -D -o wazuh -g wazuh -m 0660 "$WORK/var/ossec/etc/$d/$rel" "$OSSEC/etc/$d/$rel"
    done
  fi
done
shopt -u nullglob

# Any managed <list> block must be gone if the backup predates deployment.
if grep -q "SHADOWMATRIX-LISTS-BEGIN" "$OSSEC/etc/ossec.conf"; then
  warn "restored ossec.conf still contains the SHADOWMATRIX-LISTS block (backup was taken after a deploy)"
fi

log "wazuh-analysisd -t"
"$OSSEC/bin/wazuh-analysisd" -t 2>&1 | tee "$PRE/analysisd-t.log"
grep -Eiq 'error|critical' "$PRE/analysisd-t.log" && die "restored configuration fails the test; inspect $PRE/analysisd-t.log"

log "restarting wazuh-manager"
systemctl restart wazuh-manager
wait_manager_running 180 || die "wazuh-manager did not come back after rollback"

sha256sum "$OSSEC/etc/ossec.conf" | tee "$PRE/ossec.conf.restored.sha256"
grep -c "" "$BACKUP_DIR/etc-files.sha256" >/dev/null && \
  ( cd / && grep -E 'var/ossec/etc/(ossec.conf|rules/|lists/|decoders/)' "$BACKUP_DIR/etc-files.sha256" | grep -v '\.cdb$' | sha256sum -c --quiet ) \
  && log "restored files match backup hashes" || warn "some restored files differ from backup hashes (compiled .cdb files are excluded; check manually)"

guard_verify
log "rollback complete"
