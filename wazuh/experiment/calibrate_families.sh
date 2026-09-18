#!/usr/bin/env bash
# Calibration driver (design section 10, RUNBOOK 7.3). Runs on the HOST (Git Bash).
# Fires ONE positive interaction per family on the sensor, waits, then captures:
#   raw endpoint record, manager archives.json lines, manager alerts.json lines.
# Everything lands under results/calibration/<UTC>/<family>/ and is never a measured result.
# Usage: bash experiment/calibrate_families.sh [W1 W2 ...]
set -uo pipefail
BENCH="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MGRVG="${MGRVG:-/c/Users/Chris/wazuh414-vagrant}"
SENSORVG="$BENCH/lab/linux-sensor"
CAL_TS="${CAL_TS:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT="$BENCH/results/calibration/$CAL_TS"
mkdir -p "$OUT"
echo "$CAL_TS" > "$OUT/calibration-timestamp.txt"

mgr()    { (cd "$MGRVG"    && vagrant ssh -c "$1" 2>/dev/null) | tr -d '\r'; }
sensor() { (cd "$SENSORVG" && vagrant ssh -c "$1" 2>/dev/null) | tr -d '\r'; }
# run on the sensor as root with the lab environment loaded, from the staged interactions copy
sensor_lab() { sensor "sudo bash -c '. /opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh && cd /home/vagrant/shadowmatrix-lab && $1'"; }

declare -A RAW PAT
RAW[W1]=/opt/shadowmatrix-wazuh-lab/logs/proxy/access.json;    PAT[W1]='/shadowmatrix-finance-decoy/acquisition-plan.pdf'
RAW[W2]='/opt/shadowmatrix-wazuh-lab/logs/postgres/*.json';    PAT[W2]='decoy_finance_ledger'
RAW[W3]=/opt/shadowmatrix-wazuh-lab/logs/named/query.log;      PAT[W3]='vault-backup.shadow.test'
RAW[W4]=/var/ossec/logs/ossec.log;                             PAT[W4]='decoy-payroll-2026.xlsx'
RAW[W5]=/var/log/audit/audit.log;                              PAT[W5]='decoy-ssh-backup.key'

FAMILIES=("$@"); [ ${#FAMILIES[@]} -gt 0 ] || FAMILIES=(W1 W2 W3 W4 W5)
echo "calibration $CAL_TS families: ${FAMILIES[*]}"
echo "host UTC $(date -u +%FT%TZ); manager UTC $(mgr 'date -u +%FT%TZ'); sensor UTC $(sensor 'date -u +%FT%TZ')" | tee "$OUT/clocks-before.txt"

for fam in "${FAMILIES[@]}"; do
  d="$OUT/$fam"; mkdir -p "$d"; low=$(echo "$fam" | tr A-Z a-z)
  date -u +%FT%TZ > "$d/fired-at-utc.txt"
  echo "=== $fam positive fired at $(cat "$d/fired-at-utc.txt")"
  sensor_lab "bash interactions/families/$low.sh positive; echo exit=\$?" | tee "$d/command-output.txt"
  sleep 20
  sensor "sudo grep -F -- '${PAT[$fam]}' ${RAW[$fam]} 2>/dev/null | tail -n 5" > "$d/raw-endpoint-record.txt"
  mgr "sudo grep -F -- '${PAT[$fam]}' /var/ossec/logs/archives/archives.json 2>/dev/null | tail -n 5" > "$d/archives.jsonl"
  mgr "sudo grep -F -- '${PAT[$fam]}' /var/ossec/logs/alerts/alerts.json 2>/dev/null | tail -n 5" > "$d/alerts.jsonl"
  echo "--- $fam: raw=$(wc -l < "$d/raw-endpoint-record.txt") archives=$(wc -l < "$d/archives.jsonl") alerts=$(wc -l < "$d/alerts.jsonl")"
  python - "$d/archives.jsonl" "$d/alerts.jsonl" <<'PY'
import json, sys
for path in sys.argv[1:]:
    kind = path.rsplit('/',1)[-1]
    for line in open(path, encoding='utf-8', errors='replace'):
        line=line.strip()
        if not line: continue
        try: a=json.loads(line)
        except Exception as e: print(f"  [{kind}] unparsable: {e}"); continue
        rule=a.get('rule',{}); dec=a.get('decoder',{})
        print(f"  [{kind}] ts={a.get('timestamp')} agent={a.get('agent',{}).get('name')} decoder={dec.get('name')} rule.id={rule.get('id')} level={rule.get('level')} groups={rule.get('groups')}")
        data=a.get('data',{})
        if isinstance(data,dict):
            keys=sorted(data.keys()); print(f"     data keys: {keys[:25]}")
        for k in ('syscheck',):
            if k in a: print(f"     {k}.path={a[k].get('path')} event={a[k].get('event')}")
PY
done
echo "host UTC $(date -u +%FT%TZ); manager UTC $(mgr 'date -u +%FT%TZ'); sensor UTC $(sensor 'date -u +%FT%TZ')" | tee "$OUT/clocks-after.txt"
echo "calibration capture done: $OUT"
