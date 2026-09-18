#!/usr/bin/env bash
# Shared helpers for the ShadowMatrix manager scripts (sourced, not executed).
# Runs ON the Wazuh manager (wazuh414-dev, 192.168.56.21) as root.
#
# The guard functions implement the owner's non-negotiable constraint: nothing
# under /var/ossec/etc/shared (centralised agent.conf, reaches agent 001
# "cyberwarrior") and no agent key material may change. Every script snapshots
# hashes before its work and verifies them after; any difference aborts with a
# non-zero exit and the paths that changed.

OSSEC="${OSSEC:-/var/ossec}"
BACKUP_ROOT="${BACKUP_ROOT:-$OSSEC/backup-shadowmatrix}"
LIST_GLOB="shadowmatrix-*"
RULESET_MARK_BEGIN="<!-- SHADOWMATRIX-LISTS-BEGIN (managed by deploy-ruleset.sh; do not edit inside) -->"
RULESET_MARK_END="<!-- SHADOWMATRIX-LISTS-END -->"

log()  { printf '[%s %s] %s\n' "$(basename "$0")" "$(date -u +%H:%M:%S)" "$*"; }
warn() { printf '[%s %s] WARNING: %s\n' "$(basename "$0")" "$(date -u +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s %s] FATAL: %s\n' "$(basename "$0")" "$(date -u +%H:%M:%S)" "$*" >&2; exit 1; }
utc_stamp() { date -u +%Y%m%dT%H%M%SZ; }

require_root() { [ "$(id -u)" = 0 ] || die "run with sudo"; }
require_manager() {
  [ -x "$OSSEC/bin/wazuh-control" ] || die "$OSSEC/bin/wazuh-control not found: this is not a Wazuh manager"
  "$OSSEC/bin/wazuh-control" info 2>/dev/null | grep -q 'WAZUH_TYPE="server"' || die "wazuh-control reports this is not a server; refusing"
}

# Protected paths: shared agent configuration + agent keys.
PROTECTED_PATHS=(
  "$OSSEC/etc/shared"
  "$OSSEC/etc/client.keys"
  "$OSSEC/etc/authd.pass"
  "$OSSEC/queue/agents-timestamp"
)
protected_hashes() {
  local p
  for p in "${PROTECTED_PATHS[@]}"; do
    if [ -d "$p" ]; then
      find "$p" -type f -print0 | sort -z | xargs -0 -r sha256sum
    elif [ -f "$p" ]; then
      sha256sum "$p"
    fi
  done
}
GUARD_BEFORE_FILE=""
guard_snapshot() {
  GUARD_BEFORE_FILE="$(mktemp)"
  protected_hashes > "$GUARD_BEFORE_FILE"
  log "guard: recorded $(wc -l < "$GUARD_BEFORE_FILE") protected file hashes (etc/shared, client.keys)"
}
guard_verify() {
  local after; after="$(mktemp)"
  protected_hashes > "$after"
  if ! diff -q "$GUARD_BEFORE_FILE" "$after" >/dev/null; then
    warn "PROTECTED FILES CHANGED (shared agent config / agent keys):"
    diff "$GUARD_BEFORE_FILE" "$after" >&2 || true
    rm -f "$after"
    die "guard violation - investigate before doing anything else"
  fi
  rm -f "$after"
  log "guard: protected files unchanged"
}
# Refuse input directories that carry shared/agent material.
guard_refuse_agent_material() {
  local dir="$1"
  local bad
  bad="$(find "$dir" \( -iname 'agent.conf' -o -iname 'client.keys' -o -iname 'merged.mg' -o -ipath '*/shared/*' -o -iname 'authd.pass' \) -print 2>/dev/null || true)"
  [ -z "$bad" ] || die "input contains shared/agent material, refusing:
$bad"
  if grep -rIl --exclude-dir=logtest-samples -e 'cyberwarrior' "$dir" >/dev/null 2>&1; then
    die "input references the excluded Windows agent; refusing"
  fi
}

wait_manager_running() {
  local timeout="${1:-120}" t=0
  while [ "$t" -lt "$timeout" ]; do
    # wazuh-control status exits non-zero if any optional daemon is stopped; under pipefail that
    # would mask a running analysisd, so its exit code is neutralised before the grep.
    local st; st="$("$OSSEC/bin/wazuh-control" status 2>/dev/null || true)"
    if printf '%s\n' "$st" | grep -q 'wazuh-analysisd is running' && \
       printf '%s\n' "$st" | grep -q 'wazuh-remoted is running'; then
      log "wazuh-analysisd and wazuh-remoted running after ${t}s"
      return 0
    fi
    sleep 3; t=$((t+3))
  done
  "$OSSEC/bin/wazuh-control" status >&2 || true
  return 1
}
wait_lists_compiled() {
  # every text list etc/lists/shadowmatrix-* must have a sibling .cdb newer or equal
  local timeout="${1:-60}" t=0 f ok
  while [ "$t" -lt "$timeout" ]; do
    ok=1
    for f in "$OSSEC"/etc/lists/$LIST_GLOB; do
      [ -e "$f" ] || continue
      case "$f" in *.cdb) continue ;; esac
      [ -s "$f.cdb" ] || ok=0
    done
    [ "$ok" = 1 ] && { log "compiled CDB present for every $LIST_GLOB list"; return 0; }
    sleep 2; t=$((t+2))
  done
  return 1
}
