#!/usr/bin/env bash
# Post-run pipeline (RUNBOOK sections 10-13). Runs on the HOST (Git Bash) after run_trials.py exited.
#   bash experiment/postrun.sh <RUN_ID>
# 1 pull trials.jsonl + run-manifest.json + runner.log from the sensor
# 2 export raw alerts on the manager (verbatim lines, cyberwarrior excluded), pull raw-alerts.jsonl + export-report.json
# 3 score on the host (independent scorer), summarize
# 4 dashboard screenshots (needs DASH_URL/DASH_USER/DASH_PASS in the environment; skipped otherwise)
# 5 checksums.sha256 for the run directory
set -euo pipefail
RUN_ID="${1:?RUN_ID}"
BENCH="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MGRVG="${MGRVG:-/c/Users/Chris/wazuh414-vagrant}"
SENSORVG="$BENCH/lab/linux-sensor"
RUN="$BENCH/results/measured/$RUN_ID"
mkdir -p "$RUN"
mgr()    { (cd "$MGRVG"    && vagrant ssh -c "$1" 2>/dev/null) | tr -d '\r'; }
sensor() { (cd "$SENSORVG" && vagrant ssh -c "$1" 2>/dev/null) | tr -d '\r'; }
pull_sensor() { sensor "sudo cat '$1'" > "$2"; }
log() { printf '[postrun %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

log "clocks after run"
{ echo "host now: $(date -u +%FT%TZ)"; echo "manager Date header (from host): $(curl -sk -I https://192.168.56.21/ | grep -i '^date:')"; sensor 'echo "sensor now: $(date -u +%FT%TZ)"; timedatectl | grep -E "synchronized|NTP service"'; mgr 'echo "manager now: $(date -u +%FT%TZ)"; timedatectl | grep -E "synchronized|NTP service"'; } | tee "$RUN/clocks-after.txt"

log "1 pull runner outputs from sensor"
SRC="/home/vagrant/shadowmatrix-lab/results/measured/$RUN_ID"
pull_sensor "$SRC/trials.jsonl" "$RUN/trials.jsonl"
pull_sensor "$SRC/run-manifest.json" "$RUN/run-manifest.json"
pull_sensor "$SRC/runner.log" "$RUN/runner.log"
sensor "sudo sha256sum $SRC/trials.jsonl $SRC/run-manifest.json" | tee "$RUN/sensor-side.sha256"
sha256sum "$RUN/trials.jsonl" "$RUN/run-manifest.json" | tee "$RUN/host-side.sha256"
echo "trials lines: $(wc -l < "$RUN/trials.jsonl")"

log "2 export raw alerts on the manager"
(cd "$MGRVG" && vagrant upload "$RUN/trials.jsonl" "shadowmatrix-export/trials.jsonl" >/dev/null 2>&1 || { vagrant ssh -c 'mkdir -p /home/vagrant/shadowmatrix-export' >/dev/null 2>&1; vagrant upload "$RUN/trials.jsonl" "shadowmatrix-export/trials.jsonl" >/dev/null; })
(cd "$MGRVG" && vagrant upload "$BENCH/experiment/export_alerts.py" "shadowmatrix-export/export_alerts.py" >/dev/null)
# include the rotated file for today in case the run crossed a rotation (exporter reads several files in order)
ROTATED="$(mgr "ls /var/ossec/logs/alerts/$(date -u +%Y)/$(date -u +%b)/ossec-alerts-$(date -u +%d).json.gz 2>/dev/null || true")"
ALERT_ARGS="--alerts /var/ossec/logs/alerts/alerts.json"
[ -n "$ROTATED" ] && ALERT_ARGS="--alerts $ROTATED $ALERT_ARGS"
mgr "cd /home/vagrant/shadowmatrix-export && sudo python3 export_alerts.py $ALERT_ARGS --trials trials.jsonl --run-id $RUN_ID --pad-seconds 5 --out raw-alerts.jsonl --report export-report.json; echo export-exit=\$?; sudo chown vagrant:vagrant raw-alerts.jsonl export-report.json" | tee "$RUN/export.log"
mgr "cat /home/vagrant/shadowmatrix-export/raw-alerts.jsonl" > "$RUN/raw-alerts.jsonl"
mgr "cat /home/vagrant/shadowmatrix-export/export-report.json" > "$RUN/export-report.json"
mgr "sha256sum /home/vagrant/shadowmatrix-export/raw-alerts.jsonl" | tee -a "$RUN/sensor-side.sha256"
sha256sum "$RUN/raw-alerts.jsonl" | tee -a "$RUN/host-side.sha256"
python -m json.tool "$RUN/export-report.json" | head -n 40

log "3 score + summarize on the host"
python "$BENCH/experiment/score_trials.py" --trials "$RUN/trials.jsonl" --alerts "$RUN/raw-alerts.jsonl" --manifest "$BENCH/inputs/trial-manifest.json" --asset-manifest "$BENCH/config/cdb/compiled-asset-manifest.json" --out "$RUN/scored.json"
DEPLOY_REPORT="$(ls -d "$RUN"/deploy-report-* 2>/dev/null | tail -n 1 || true)"
SUM_ARGS=(--scored "$RUN/scored.json" --export-report "$RUN/export-report.json" --out-json "$RUN/summary.json" --out-md "$RUN/summary.md" --compile-report "$BENCH/config/compile-report.json")
[ -f "$RUN/environment.json" ] && SUM_ARGS+=(--environment "$RUN/environment.json")
[ -n "$DEPLOY_REPORT" ] && SUM_ARGS+=(--deploy-report "$DEPLOY_REPORT")
python "$BENCH/experiment/summarize.py" "${SUM_ARGS[@]}"

log "4 dashboard screenshots"
if [ -n "${DASH_URL:-}" ] && [ -n "${DASH_USER:-}" ] && [ -n "${DASH_PASS:-}" ]; then
  RUN_W="$(cygpath -m "$RUN" 2>/dev/null || echo "$RUN")"   # Python on Windows needs a drive-letter path
  FROM="$(python -c "import json;t=[json.loads(l) for l in open(r'$RUN_W/trials.jsonl')];print(min(x['startedAtUtc'] for x in t))")"
  TO="$(python -c "import json;t=[json.loads(l) for l in open(r'$RUN_W/trials.jsonl')];print(max(x['windowEndUtc'] for x in t))")"
  NODE_PATH="${PW_NODE_PATH:-}" node "$BENCH/experiment/dashboard_screenshots.js" "$RUN/screenshots" "$FROM" "$TO" 002 || log "screenshots failed (non-fatal)"
else
  log "DASH_* not set; screenshots skipped"
fi

log "5 checksums"
(cd "$RUN" && find . -type f ! -name checksums.sha256 -print0 | sort -z | xargs -0 sha256sum > checksums.sha256 && wc -l checksums.sha256)
log "done: $RUN"
