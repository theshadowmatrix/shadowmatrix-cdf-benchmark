#!/usr/bin/env bash
# =============================================================================
# record_environment.sh - gather CONTRACT.md section 7 facts into environment.json
#
# Phases (each prints ONE JSON object to stdout):
#   --phase host      run on the Windows host in Git Bash (OS, CPU, RAM, VirtualBox,
#                     Vagrant, git commits, sha256 of inputs and generated files)
#   --phase manager   run INSIDE the manager VM as root (Wazuh version/revision,
#                     indexer/dashboard packages, kernel, df, free, ossec.conf sha256,
#                     ruleset file hashes, sensor agent status, date -u, timedatectl)
#   --phase sensor    run INSIDE the sensor VM as root (kernel, wazuh-agent, docker,
#                     image digests, bind9, auditd, postgres, date -u, timedatectl)
#   --phase all       (host, Git Bash) runs host locally, manager and sensor through
#                     `vagrant ssh -c` with this script piped over stdin, then merges
#   --merge a.json b.json ... -o environment.json   merge phase outputs (python3 one-liner)
#
# Options: -o <file> output path (default stdout for single phases,
#          results/measured/<runId>/environment.json is the caller's choice),
#          --run-id <id> recorded in the document.
# Guest phases never enumerate other agents: only the sensor agent line is kept.
# =============================================================================
set -euo pipefail

BENCH_DIR_DEFAULT="<HOST_USER_HOME>/Documents/shadowmatrix/wazuh-benchmark"
SHADOWMATRIX_DIR_DEFAULT="<HOST_USER_HOME>/Documents/shadowmatrix"
MANAGER_VAGRANT_DIR="${MANAGER_VAGRANT_DIR:-<HOST_USER_HOME>/wazuh414-vagrant}"
SENSOR_VAGRANT_DIR="${SENSOR_VAGRANT_DIR:-$BENCH_DIR_DEFAULT/lab/linux-sensor}"
SENSOR_AGENT_NAME="shadowmatrix-linux-sensor"

PHASE=""; OUT=""; RUN_ID=""; MERGE_FILES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --phase) PHASE="$2"; shift 2 ;;
    --merge) PHASE="merge"; shift; while [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; do MERGE_FILES+=("$1"); shift; done ;;
    -o|--out) OUT="$2"; shift 2 ;;
    --run-id) RUN_ID="$2"; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$PHASE" ] || { echo "usage: $0 --phase host|manager|sensor|all [-o file] | --merge f1 f2 ... -o file" >&2; exit 2; }

PY="$(command -v python3 || command -v python || true)"
[ -n "$PY" ] || { echo "python3/python not found" >&2; exit 1; }

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
# emit key "value"  -> one file per key, assembled into JSON by python (no quoting pitfalls)
emit() { printf '%s' "$2" > "$TMPD/$1"; }
run_or() { local out; if out="$("$@" 2>&1)"; then printf '%s' "$out"; else printf 'unavailable (%s)' "$1"; fi; }
sha_file() { if [ -f "$1" ]; then sha256sum "$1" | awk '{print $1}'; else echo "missing"; fi; }
# hash every regular file under a directory -> "relpath  sha" lines
sha_dir() { if [ -d "$1" ]; then ( cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum | sed 's/ \*/  /' ); fi; }

assemble() { # section-name -> prints JSON {"<section>": {key: value...}} from $TMPD
  "$PY" - "$1" "$TMPD" "$RUN_ID" <<'PY'
import json, os, sys, datetime
section, d, run_id = sys.argv[1:4]
obj = {}
for k in sorted(os.listdir(d)):
    v = open(os.path.join(d, k), encoding="utf-8", errors="replace").read()
    if k.endswith("__lines"):
        obj[k[:-7]] = [l for l in v.splitlines() if l.strip()]
    elif k.endswith("__json"):
        try: obj[k[:-6]] = json.loads(v)
        except Exception: obj[k[:-6]] = v
    else:
        obj[k] = v.strip()
doc = {"recordedAtUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), section: obj}
if run_id: doc["runId"] = run_id
print(json.dumps(doc, indent=2, sort_keys=True))
PY
}

phase_host() {
  emit dateUtc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  emit os "$(run_or powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version")"
  emit cpu "$(run_or powershell -NoProfile -Command "(Get-CimInstance Win32_Processor | Select-Object -First 1).Name")"
  emit cpuCores "$(run_or powershell -NoProfile -Command "(Get-CimInstance Win32_Processor | Measure-Object NumberOfLogicalProcessors -Sum).Sum")"
  emit ramMB "$(run_or powershell -NoProfile -Command "[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1MB)")"
  VBM=""; for c in "${VBOX_MSI_INSTALL_PATH:-}/VBoxManage.exe" "${VBOX_INSTALL_PATH:-}/VBoxManage.exe" "/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"; do [ -x "$c" ] && { VBM="$c"; break; }; done
  emit virtualbox "$( if [ -n "$VBM" ]; then "$VBM" --version 2>/dev/null; else echo "unavailable (VBoxManage not found)"; fi )"
  emit vagrant "$(run_or vagrant --version)"
  emit gitCommitShadowmatrix "$(run_or git -C "$SHADOWMATRIX_DIR_DEFAULT" rev-parse HEAD)"
  emit gitCommitWazuhBenchmark "$(run_or git -C "$BENCH_DIR_DEFAULT" rev-parse HEAD)"
  emit gitStatusWazuhBenchmarkDirty "$( (git -C "$BENCH_DIR_DEFAULT" status --porcelain 2>/dev/null | grep -q . && echo yes) || echo no)"
  # Inputs (contract section 7)
  emit sha256MinimalPlan "$(sha_file "$BENCH_DIR_DEFAULT/inputs/minimal-plan.json")"
  emit sha256TrialManifest "$(sha_file "$BENCH_DIR_DEFAULT/inputs/trial-manifest.json")"
  emit sha256CalibrationProfile "$(sha_file "$BENCH_DIR_DEFAULT/adapter/calibration-profile.json")"
  emit sha256GeneratedCdb__lines "$(sha_dir "$BENCH_DIR_DEFAULT/config/cdb")"
  emit sha256GeneratedRules__lines "$(sha_dir "$BENCH_DIR_DEFAULT/config/rules")"
  emit sha256Decoders__lines "$(sha_dir "$BENCH_DIR_DEFAULT/config/decoders")"
  emit sha256AgentConf "$(sha_file "$BENCH_DIR_DEFAULT/config/agents/linux-agent.conf")"
  emit sha256SensorProvision "$(sha_file "$BENCH_DIR_DEFAULT/lab/linux-sensor/provision.sh")"
  assemble host
}

phase_manager() {
  [ -x /var/ossec/bin/wazuh-control ] || { echo "not a Wazuh manager" >&2; exit 1; }
  emit dateUtc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  emit hostname "$(hostname)"
  emit kernel "$(uname -r)"
  emit os "$(. /etc/os-release && echo "$PRETTY_NAME")"
  emit wazuhControlInfo__lines "$(/var/ossec/bin/wazuh-control info 2>/dev/null)"
  emit wazuhManagerPkg "$(dpkg-query -W -f='${Version}' wazuh-manager 2>/dev/null || echo unavailable)"
  emit wazuhIndexerPkg "$(dpkg-query -W -f='${Version}' wazuh-indexer 2>/dev/null || echo unavailable)"
  emit wazuhDashboardPkg "$(dpkg-query -W -f='${Version}' wazuh-dashboard 2>/dev/null || echo unavailable)"
  emit services "$(systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard 2>/dev/null | tr '\n' ' ')"
  emit dfH__lines "$(df -h / 2>/dev/null)"
  emit freeM__lines "$(free -m 2>/dev/null)"
  emit timedatectl__lines "$(timedatectl 2>/dev/null)"
  emit sha256OssecConf "$(sha_file /var/ossec/etc/ossec.conf)"
  emit rulesetBlock__lines "$(sed -n '/<ruleset>/,/<\/ruleset>/p' /var/ossec/etc/ossec.conf)"
  emit sha256EtcRules__lines "$(sha_dir /var/ossec/etc/rules)"
  emit sha256EtcLists__lines "$(sha_dir /var/ossec/etc/lists)"
  emit sha256EtcDecoders__lines "$(sha_dir /var/ossec/etc/decoders)"
  emit sha256StockRulesetCount "$(find /var/ossec/ruleset -type f 2>/dev/null | wc -l)"
  emit sha256StockRulesetDigest "$( (cd / && find var/ossec/ruleset -type f -print0 2>/dev/null | sort -z | xargs -0 -r sha256sum) | sha256sum | awk '{print $1}')"
  # Only the sensor agent's line is recorded; other agents are never listed here.
  emit sensorAgentStatus "$(/var/ossec/bin/agent_control -l 2>/dev/null | grep -F "Name: $SENSOR_AGENT_NAME," || echo "sensor agent not enrolled")"
  emit alertsJsonExists "$([ -f /var/ossec/logs/alerts/alerts.json ] && echo yes || echo no)"
  assemble manager
}

phase_sensor() {
  emit dateUtc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  emit hostname "$(hostname)"
  emit kernel "$(uname -r)"
  emit os "$(. /etc/os-release && echo "$PRETTY_NAME")"
  emit ipv4__lines "$(ip -o -4 addr show 2>/dev/null | awk '{print $2, $4}')"
  emit timedatectl__lines "$(timedatectl 2>/dev/null)"
  emit wazuhAgentPkg "$(dpkg-query -W -f='${Version}' wazuh-agent 2>/dev/null || echo unavailable)"
  emit wazuhAgentState__lines "$(grep -E "^(status|last_keepalive|last_ack)=" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null)"
  emit sha256AgentOssecConf "$(sha_file /var/ossec/etc/ossec.conf)"
  emit dockerServer "$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unavailable)"
  emit dockerPkg "$(dpkg-query -W -f='${Version}' docker-ce 2>/dev/null || echo unavailable)"
  emit composePlugin "$(docker compose version --short 2>/dev/null || echo unavailable)"
  emit imageDigests__lines "$(docker image inspect --format '{{index .RepoTags 0}} {{index .RepoDigests 0}}' localstack/localstack:4.14.0 nginx:1.27-alpine postgres:16-alpine 2>/dev/null)"
  emit containers__lines "$(docker ps --format '{{.Names}} {{.Image}} {{.Status}} {{.Ports}}' 2>/dev/null)"
  emit bind9Pkg "$(dpkg-query -W -f='${Version}' bind9 2>/dev/null || echo unavailable)"
  emit named "$(named -v 2>/dev/null || echo unavailable)"
  emit auditdPkg "$(dpkg-query -W -f='${Version}' auditd 2>/dev/null || echo unavailable)"
  emit auditRules__lines "$(auditctl -l 2>/dev/null | grep shadowmatrix_read || true)"
  emit postgresServer "$(docker exec shadowmatrix-postgres postgres --version 2>/dev/null || echo unavailable)"
  emit postgresClientPkg "$(dpkg-query -W -f='${Version}' postgresql-client 2>/dev/null || echo unavailable)"
  emit localstackVersion "$(curl -fsS -m 5 http://127.0.0.1:4566/_localstack/info 2>/dev/null | "$PY" -c 'import json,sys; print(json.load(sys.stdin).get("version","unknown"))' 2>/dev/null || echo unavailable)"
  emit provisionVersions__json "$(cat /opt/shadowmatrix-wazuh-lab/results/provision-versions.json 2>/dev/null || echo '"unavailable"')"
  emit listeners__lines "$(ss -H -lntup 2>/dev/null | awk '{print $1, $5, $7}')"
  # Do NOT read the decoy/control files here: reading the audit decoy fires the W5 rule
  # (observed 2026-09-11T00:02:26Z when this recorder ran during the W1 warm-up window).
  # Record metadata only (stat), never content hashes, while a run may be active.
  emit assetStat__lines "$(stat -c '%n %s %Y %a' /opt/shadowmatrix-wazuh-lab/fim/* /opt/shadowmatrix-wazuh-lab/audit/* 2>/dev/null)"
  assemble sensor
}

merge_json() { # files... -> stdout
  "$PY" - "$RUN_ID" "$@" <<'PY'
import json, sys
out = {"schema": "shadowmatrix-environment-v1", "phases": {}}
if sys.argv[1]:
    out["runId"] = sys.argv[1]
for f in sys.argv[2:]:
    d = json.load(open(f, encoding="utf-8"))
    for k, v in d.items():
        if k in ("recordedAtUtc",):
            continue
        if k == "runId":
            out["runId"] = v
        else:
            out["phases"][k] = v
            out["phases"][k]["recordedAtUtc"] = d.get("recordedAtUtc")
print(json.dumps(out, indent=2, sort_keys=True))
PY
}

write_out() { if [ -n "$OUT" ]; then mkdir -p "$(dirname "$OUT")"; cat > "$OUT"; echo "wrote $OUT" >&2; else cat; fi; }

case "$PHASE" in
  host)    phase_host    | write_out ;;
  manager) phase_manager | write_out ;;
  sensor)  phase_sensor  | write_out ;;
  merge)   [ "${#MERGE_FILES[@]}" -gt 0 ] || { echo "--merge needs files" >&2; exit 2; }; merge_json "${MERGE_FILES[@]}" | write_out ;;
  all)
    SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
    phase_host > "$TMPD/host.json"
    ( cd "$MANAGER_VAGRANT_DIR" && vagrant ssh -c "sudo bash -s -- --phase manager" < "$SELF" ) > "$TMPD/manager.json"
    ( cd "$SENSOR_VAGRANT_DIR"  && vagrant ssh -c "sudo bash -s -- --phase sensor"  < "$SELF" ) > "$TMPD/sensor.json"
    merge_json "$TMPD/host.json" "$TMPD/manager.json" "$TMPD/sensor.json" | write_out ;;
  *) echo "unknown phase: $PHASE" >&2; exit 2 ;;
esac
