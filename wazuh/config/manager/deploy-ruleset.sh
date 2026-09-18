#!/usr/bin/env bash
# =============================================================================
# deploy-ruleset.sh - deploy generated ShadowMatrix CDB lists / rules (/decoders)
# Runs ON the manager (wazuh414-dev):   sudo bash deploy-ruleset.sh <deploy-dir> [--skip-restart]
#
# <deploy-dir> layout (produced by the adapter + calibration; see README.md):
#   lists/shadowmatrix-*            CDB text lists (no extension), key:value lines
#   rules/*.xml                     generated rule files (e.g. shadowmatrix_rules.xml)
#   decoders/*.xml                  optional custom decoders (only after calibration)
#   logtest-samples/*.json          one sample per file, shape:
#     { "sampleId": "w4-positive", "location": "/opt/shadowmatrix-wazuh-lab/fim",
#       "log": "<raw log line exactly as the agent sends it>",
#       "expectedRuleId": 110131,               # int, or null for "no rule required"
#       "forbiddenRuleIdRange": [110100,110149] # optional: fail if a rule in range fires
#     }
#   Control samples use "expectedRuleId": null + "forbiddenRuleIdRange".
#
# Sequence (design section 6, contract section 1):
#   0  guard snapshot (etc/shared + agent keys hashes), refuse agent material
#   1  backup via backup-manager-config.sh
#   2  copy lists -> /var/ossec/etc/lists/, rules -> etc/rules/, decoders -> etc/decoders/  (wazuh:wazuh 0660)
#   3  insert <list>etc/lists/shadowmatrix-*</list> into <ruleset> (python3, marker comment, idempotent)
#   4  /var/ossec/bin/wazuh-analysisd -t    (configuration test)
#   5  wazuh-logtest every sample (fresh logtest session loads the ruleset from disk); FAIL on mismatch
#   6  systemctl restart wazuh-manager; wait for analysisd/remoted running and .cdb compiled
#   7  guard verify
# On any failure the script exits non-zero and prints the backup directory to
# hand to rollback-ruleset.sh. Nothing here touches agents.
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$HERE/common.sh"

DEPLOY_DIR="${1:-}"
SKIP_RESTART=0
[ "${2:-}" = "--skip-restart" ] && SKIP_RESTART=1
[ -n "$DEPLOY_DIR" ] && [ -d "$DEPLOY_DIR" ] || die "usage: sudo bash deploy-ruleset.sh <deploy-dir> [--skip-restart]"
DEPLOY_DIR="$(cd "$DEPLOY_DIR" && pwd)"
[ -d "$DEPLOY_DIR/lists" ] || die "missing $DEPLOY_DIR/lists"
[ -d "$DEPLOY_DIR/rules" ] || die "missing $DEPLOY_DIR/rules"
[ -d "$DEPLOY_DIR/logtest-samples" ] || die "missing $DEPLOY_DIR/logtest-samples (calibration must provide samples; refusing to deploy untested rules)"

require_root
require_manager
guard_refuse_agent_material "$DEPLOY_DIR"
guard_snapshot

REPORT_DIR="$DEPLOY_DIR/deploy-report-$(utc_stamp)"
mkdir -p "$REPORT_DIR"
T0=$(date +%s.%N)

# ---- 1 backup ---------------------------------------------------------------
log "step 1: backup"
BACKUP_OUT="$(bash "$HERE/backup-manager-config.sh")"
BACKUP_DIR="$(printf '%s\n' "$BACKUP_OUT" | awk -F= '/^BACKUP_DIR=/{print $2}')"
[ -d "$BACKUP_DIR" ] || die "backup failed"
echo "$BACKUP_DIR" > "$REPORT_DIR/backup-dir.txt"
log "backup at $BACKUP_DIR (rollback: sudo bash rollback-ruleset.sh $BACKUP_DIR)"

fail_with_hint() {
  warn "$1"
  warn "configuration on disk has been changed but the manager was NOT restarted."
  warn "roll back with: sudo bash $HERE/rollback-ruleset.sh $BACKUP_DIR"
  exit 1
}

# ---- 2 copy files -----------------------------------------------------------
log "step 2: copy lists/rules/decoders"
shopt -s nullglob
LIST_NAMES=()
for f in "$DEPLOY_DIR"/lists/$LIST_GLOB; do
  case "$f" in *.cdb) continue ;; esac
  base="$(basename "$f")"
  # sanity: key:value lines, no control assets are checkable only by the adapter;
  # here we just refuse duplicate keys (Wazuh would compile the last one silently).
  if [ -s "$f" ]; then
    dupes="$(cut -d: -f1 "$f" | sort | uniq -d || true)"
    [ -z "$dupes" ] || fail_with_hint "duplicate keys in list $base: $dupes"
  fi
  if [ ! -s "$f" ]; then
    # The Wazuh API/dashboard rejects zero-byte CDB lists ("Bad format in CDB list"),
    # observed on 4.14.7 during calibration on 2026-09-10. analysisd accepts them, but an
    # empty list can never match anything, so it is neither installed nor referenced.
    log "skipping EMPTY list $base (no bindings of that asset type in the plan)"
    echo "SKIPPED_EMPTY $base" | tee -a "$REPORT_DIR/deployed-files.sha256" >/dev/null
    rm -f "$OSSEC/etc/lists/$base" "$OSSEC/etc/lists/$base.cdb"
    continue
  fi
  install -o wazuh -g wazuh -m 0660 "$f" "$OSSEC/etc/lists/$base"
  rm -f "$OSSEC/etc/lists/$base.cdb"   # force recompilation on restart
  LIST_NAMES+=("$base")
  sha256sum "$OSSEC/etc/lists/$base" | tee -a "$REPORT_DIR/deployed-files.sha256"
done
[ "${#LIST_NAMES[@]}" -gt 0 ] || fail_with_hint "no lists named $LIST_GLOB in $DEPLOY_DIR/lists"
for f in "$DEPLOY_DIR"/rules/*.xml; do
  install -o wazuh -g wazuh -m 0660 "$f" "$OSSEC/etc/rules/$(basename "$f")"
  sha256sum "$OSSEC/etc/rules/$(basename "$f")" | tee -a "$REPORT_DIR/deployed-files.sha256"
done
if [ -d "$DEPLOY_DIR/decoders" ]; then
  for f in "$DEPLOY_DIR"/decoders/*.xml; do
    install -o wazuh -g wazuh -m 0660 "$f" "$OSSEC/etc/decoders/$(basename "$f")"
    sha256sum "$OSSEC/etc/decoders/$(basename "$f")" | tee -a "$REPORT_DIR/deployed-files.sha256"
  done
fi
shopt -u nullglob

# ---- 3 <ruleset> lists (python3, marker-based, idempotent) ------------------
log "step 3: <list> entries in ossec.conf"
python3 - "$OSSEC/etc/ossec.conf" "$RULESET_MARK_BEGIN" "$RULESET_MARK_END" "${LIST_NAMES[@]}" <<'PY' || fail_with_hint "ossec.conf edit failed"
import re, sys, shutil, time
conf, mark_begin, mark_end, *names = sys.argv[1:]
text = open(conf, encoding="utf-8").read()
orig = text
entries = "\n".join("    <list>etc/lists/%s</list>" % n for n in sorted(names))
block = "%s\n%s\n    %s" % (mark_begin, entries, mark_end)
if mark_begin in text and mark_end in text:
    text = text[:text.index(mark_begin)] + block + text[text.index(mark_end) + len(mark_end):]
else:
    m = re.search(r"([ \t]*)</ruleset>", text)
    if not m:
        sys.exit("no </ruleset> in ossec.conf")
    text = text[:m.start()] + "    " + block + "\n" + text[m.start():]
# any stray shadowmatrix list entries outside the marker block would duplicate: refuse
outside = re.sub(re.escape(mark_begin) + r".*?" + re.escape(mark_end), "", text, flags=re.S)
if re.search(r"<list>etc/lists/shadowmatrix-", outside):
    sys.exit("shadowmatrix <list> entries exist outside the managed block; clean ossec.conf first")
if text != orig:
    shutil.copy2(conf, conf + ".pre-shadowmatrix-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    open(conf, "w", encoding="utf-8").write(text)
    print("ossec.conf <ruleset> updated: %d list(s)" % len(names))
else:
    print("ossec.conf <ruleset> already up to date")
PY
chown root:wazuh "$OSSEC/etc/ossec.conf"; chmod 0660 "$OSSEC/etc/ossec.conf"
sed -n '/<ruleset>/,/<\/ruleset>/p' "$OSSEC/etc/ossec.conf" | tee "$REPORT_DIR/ruleset-block.xml"

# ---- 4 configuration test ---------------------------------------------------
log "step 4: wazuh-analysisd -t"
# Primary signal: the exit status of wazuh-analysisd -t (taken from PIPESTATUS, not tee).
# Secondary: only genuine analysisd ERROR/CRITICAL log lines, not any word "error"
# (e.g. inside a rule description or a file name).
set +e
"$OSSEC/bin/wazuh-analysisd" -t 2>&1 | tee "$REPORT_DIR/analysisd-t.log"
ANALYSISD_T_RC=${PIPESTATUS[0]}
set -e
echo "analysisd-t-exit=$ANALYSISD_T_RC" | tee -a "$REPORT_DIR/timing.txt"
[ "$ANALYSISD_T_RC" = 0 ] || fail_with_hint "wazuh-analysisd -t FAILED (exit $ANALYSISD_T_RC)"
if grep -Eq '(^|[[:space:]])wazuh-analysisd: (ERROR|CRITICAL):' "$REPORT_DIR/analysisd-t.log"; then
  fail_with_hint "wazuh-analysisd -t reported ERROR/CRITICAL lines"
fi
# Running -t as root may compile the lists (Lists_OP_MakeAll) and leave root-owned .cdb
# files that the wazuh user could read but never rewrite; normalise ownership now
# (again after the restart) and record what -t produced for calibration.
fix_cdb_ownership() {
  local f n=0
  for f in "$OSSEC"/etc/lists/$LIST_GLOB.cdb; do
    [ -e "$f" ] || continue
    chown wazuh:wazuh "$f"; chmod 0660 "$f"; n=$((n+1))
  done
  log "cdb ownership normalised to wazuh:wazuh 0660 on $n compiled list(s)"
}
ls -la "$OSSEC"/etc/lists/$LIST_GLOB* 2>/dev/null | tee "$REPORT_DIR/lists-after-analysisd-t.txt" || true
fix_cdb_ownership

# ---- 5 wazuh-logtest per sample --------------------------------------------
log "step 5: wazuh-logtest samples"
LOGTEST="$OSSEC/bin/wazuh-logtest"
[ -x "$LOGTEST" ] || fail_with_hint "$LOGTEST missing"
# wazuh-control status exits non-zero whenever ANY daemon is stopped (e.g. clusterd/maild), so
# under pipefail the pipeline fails even though analysisd runs; neutralise its exit code.
( "$OSSEC/bin/wazuh-control" status || true ) | grep -q 'wazuh-analysisd is running' || fail_with_hint "wazuh-analysisd is not running; wazuh-logtest needs it (start the manager first)"
SAMPLE_FAILS=0
SAMPLE_COUNT=0
SAMPLE_SKIPPED=0
SM_ALL_LO=110100; SM_ALL_HI=110149          # every ShadowMatrix rule id (CONTRACT section 5)
: > "$REPORT_DIR/logtest-results.tsv"

# Run one line through wazuh-logtest and return the rule id that fired (empty if none).
run_logtest() { # sid location logline -> sets FIRED (rule id or empty) and LOGTEST_ERR (non-empty = logtest did not run)
  local sid="$1" loc="$2" logline="$3" out rc
  set +e
  out="$(printf '%s\n' "$logline" | "$LOGTEST" -l "$loc" 2>&1)"
  rc=$?
  set -e
  printf '%s\n' "$out" > "$REPORT_DIR/logtest-$sid.txt"
  printf 'exit=%s\n' "$rc" >> "$REPORT_DIR/logtest-$sid.txt"
  LOGTEST_ERR=""
  # A transcript that never reached Phase 1 (pre-decoding) means wazuh-logtest did not
  # process the line at all (socket unreachable, session error, bad option). Such a
  # sample must FAIL, never count as "no rule fired".
  if [ "$rc" -ne 0 ]; then
    LOGTEST_ERR="wazuh-logtest exit $rc: $(printf '%s' "$out" | grep -Ei 'error|critical|refused|No such file|Traceback' | head -n1 | tr -d '\t')"
  elif ! printf '%s\n' "$out" | grep -Eq 'Phase 1|Completed pre-decoding'; then
    LOGTEST_ERR="no Phase 1 in transcript: $(printf '%s' "$out" | grep -Ei 'error|critical|refused|No such file|Traceback' | head -n1 | tr -d '\t')"
  fi
  # rule id from the "Phase 3: Completed filtering (rules)" section
  FIRED="$(printf '%s\n' "$out" | awk '/Phase 3/{p=1} p && /^[[:space:]]*id: /{gsub(/[^0-9]/,"",$2); print $2; exit}')"
}
judge() { # sid expectedLo expectedHi forbiddenLo forbiddenHi fired
  local sid="$1" elo="$2" ehi="$3" flo="$4" fhi="$5" fired="$6" verdict="PASS"
  if [ -n "${LOGTEST_ERR:-}" ]; then verdict="FAIL(logtest did not run: ${LOGTEST_ERR})"; fired=""; fi
  if [ -n "$elo" ] && [ "$verdict" = PASS ]; then
    if [ -z "$fired" ] || [ "$fired" -lt "$elo" ] || [ "$fired" -gt "$ehi" ]; then verdict="FAIL(expected rule in $elo-$ehi, fired '${fired:-none}')"; fi
  fi
  if [ "$verdict" = PASS ] && [ -n "$flo" ] && [ -n "$fired" ] && [ "$fired" -ge "$flo" ] && [ "$fired" -le "$fhi" ]; then
    verdict="FAIL(forbidden rule $fired fired)"
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$sid" "${elo:-null}${ehi:+-$ehi}" "${flo:-null}${fhi:+-$fhi}" "${fired:-none}" "$verdict" | tee -a "$REPORT_DIR/logtest-results.tsv"
  case "$verdict" in FAIL*) SAMPLE_FAILS=$((SAMPLE_FAILS+1)) ;; esac
}

# Format A (adapter output): <family>-<sensor>-positive.log / -control.log, one raw line each.
#   positive -> a rule inside the family's contract range must fire;
#   control  -> no rule in 110100-110149 may fire.
#   wazuh_fim samples cannot be replayed as text (syscheck is an internal queue) and are
#   skipped with a warning; calibration keeps the raw alerts.json record instead.
#   postgresql_jsonlog: the agent adds the label shadowmatrix_sensor at collection time, so it
#   is injected into the JSON here to mimic what analysisd receives (calibration must confirm).
family_range() { case "$1" in W1) echo "110100 110109";; W2) echo "110110 110119";; W3) echo "110120 110129";; W4) echo "110130 110139";; W5) echo "110140 110149";; *) echo "";; esac; }
sensor_location() {
  case "$1" in
    localstack_proxy_json) echo "/opt/shadowmatrix-wazuh-lab/logs/proxy/access.json";;
    postgresql_jsonlog)    echo "/opt/shadowmatrix-wazuh-lab/logs/postgres/postgresql-lab.json";;
    bind9_querylog)        echo "/opt/shadowmatrix-wazuh-lab/logs/named/query.log";;
    linux_auditd)          echo "/var/log/audit/audit.log";;
    *)                     echo "shadowmatrix-sample";;
  esac
}
for s in "$DEPLOY_DIR"/logtest-samples/*.log; do
  [ -e "$s" ] || continue
  base="$(basename "$s" .log)"
  family="${base%%-*}"; rest="${base#*-}"; class="${rest##*-}"; sensor="${rest%-*}"
  sid="$base"
  range="$(family_range "$family")"
  if [ -z "$range" ] || { [ "$class" != positive ] && [ "$class" != control ]; }; then
    warn "sample $s does not follow <family>-<sensor>-<positive|control>.log; skipping"; SAMPLE_SKIPPED=$((SAMPLE_SKIPPED+1)); continue
  fi
  if [ "$sensor" = "wazuh_fim" ]; then
    warn "sample $sid: syscheck events cannot be replayed through wazuh-logtest; skipped (calibration must verify W4 with a real alert)"
    printf '%s\t%s\t%s\t%s\t%s\n' "$sid" "-" "-" "-" "SKIPPED(fim-not-replayable)" | tee -a "$REPORT_DIR/logtest-results.tsv"
    SAMPLE_SKIPPED=$((SAMPLE_SKIPPED+1)); continue
  fi
  logline="$(head -n1 "$s")"
  case "$logline" in UNCALIBRATED*) warn "sample $sid is an uncalibrated placeholder; skipped"; SAMPLE_SKIPPED=$((SAMPLE_SKIPPED+1)); continue;; esac
  if [ "$sensor" = "postgresql_jsonlog" ] && ! printf '%s' "$logline" | grep -q '"shadowmatrix_sensor"'; then
    logline="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d["shadowmatrix_sensor"]="postgresql_jsonlog"; print(json.dumps(d,separators=(",",":")))' "$logline")"
  fi
  SAMPLE_COUNT=$((SAMPLE_COUNT+1))
  run_logtest "$sid" "$(sensor_location "$sensor")" "$logline"
  if [ "$class" = positive ]; then judge "$sid" ${range} "" "" "$FIRED"; else judge "$sid" "" "" "$SM_ALL_LO" "$SM_ALL_HI" "$FIRED"; fi
done

# Format B (hand-written calibration samples, see README.md): JSON files with explicit
# location / expectedRuleId / forbiddenRuleIdRange.
for s in "$DEPLOY_DIR"/logtest-samples/*.json; do
  [ -e "$s" ] || continue
  case "$(basename "$s")" in README*|*.example.json) continue;; esac
  SAMPLE_COUNT=$((SAMPLE_COUNT+1))
  mapfile -t meta < <(python3 - "$s" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("sampleId", ""))
print(d.get("location", "shadowmatrix-sample"))
exp = d.get("expectedRuleId")
print("" if exp is None else int(exp))
rng = d.get("forbiddenRuleIdRange") or []
print("%s %s" % (rng[0], rng[1]) if len(rng) == 2 else "")
print(json.dumps(d["log"]))
PY
  ) || { warn "cannot parse sample $s"; SAMPLE_FAILS=$((SAMPLE_FAILS+1)); continue; }
  sid="${meta[0]:-$(basename "$s" .json)}"; loc="${meta[1]}"; expected="${meta[2]}"; forbidden="${meta[3]}"
  logline="$(python3 -c 'import json,sys; sys.stdout.write(json.loads(sys.argv[1]))' "${meta[4]}")"
  run_logtest "$sid" "$loc" "$logline"
  if [ -n "$forbidden" ]; then flo="${forbidden% *}"; fhi="${forbidden#* }"; else flo=""; fhi=""; fi
  judge "$sid" "${expected}" "${expected}" "$flo" "$fhi" "$FIRED"
done

[ "$SAMPLE_COUNT" -gt 0 ] || fail_with_hint "no usable logtest samples found ($SAMPLE_SKIPPED skipped)"
[ "$SAMPLE_FAILS" = 0 ] || fail_with_hint "$SAMPLE_FAILS of $SAMPLE_COUNT logtest samples FAILED (see $REPORT_DIR/logtest-results.tsv)"
log "all $SAMPLE_COUNT logtest samples passed ($SAMPLE_SKIPPED skipped: see logtest-results.tsv)"
if [ "$SAMPLE_SKIPPED" -gt 0 ] && [ "${SM_LOGTEST_REQUIRE_ALL:-0}" = 1 ]; then
  fail_with_hint "SM_LOGTEST_REQUIRE_ALL=1 and $SAMPLE_SKIPPED samples were skipped"
fi

# ---- 6 restart --------------------------------------------------------------
if [ "$SKIP_RESTART" = 1 ]; then
  warn "--skip-restart given: lists are NOT loaded until wazuh-manager restarts"
else
  log "step 6: restart wazuh-manager (CDB lists compile at analysisd start)"
  T_RESTART0=$(date +%s.%N)
  systemctl restart wazuh-manager
  wait_manager_running 180 || fail_with_hint "wazuh-manager did not come back"
  wait_lists_compiled 60 || fail_with_hint "compiled .cdb missing for some shadowmatrix list"
  fix_cdb_ownership
  T_RESTART1=$(date +%s.%N)
  ls -la "$OSSEC"/etc/lists/$LIST_GLOB | tee "$REPORT_DIR/lists-after-restart.txt"
  python3 -c "print('restartSeconds=%.2f' % ($T_RESTART1-$T_RESTART0))" | tee -a "$REPORT_DIR/timing.txt"
fi

T1=$(date +%s.%N)
python3 -c "print('deploySeconds=%.2f' % ($T1-$T0))" | tee -a "$REPORT_DIR/timing.txt"
guard_verify
log "deploy complete; report in $REPORT_DIR"
echo "BACKUP_DIR=$BACKUP_DIR"
echo "REPORT_DIR=$REPORT_DIR"
