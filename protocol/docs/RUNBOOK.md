# Runbook: Exact Commands in Order

Companion to `docs/PROTOCOL.md` (the gated checklist you sign) and `CONTRACT.md` (the identifier authority). Run the sections in order. Do not skip section 11 (evidence to host) before section 14 (restore): a restore erases everything on the VMs.

## 0. Conventions

Three places run commands:

| Label | Where | How |
|---|---|---|
| **HOST-PS** | Windows 11 host, PowerShell 5.1 | run as-is |
| **HOST-GB** | Windows 11 host, Git Bash | run as-is |
| **MGR** | manager guest `wazuh414-dev` (`192.168.56.21`) | from `<HOST_USER_HOME>\wazuh414-vagrant`: `vagrant ssh -c "<cmd>" -- -T` |
| **SENSOR** | sensor guest `shadowmatrix-linux-sensor` (`192.168.56.24`) | from `wazuh-benchmark/lab/linux-sensor`: `vagrant ssh -c "<cmd>" -- -T` |

`-- -T` disables the pseudo-terminal so that piped output is byte-exact (no CRLF insertion) when you redirect it to a host file.

Set these once per shell. Git Bash:

```bash
export BENCH=/c/Users/Chris/Documents/shadowmatrix/wazuh-benchmark
export MGRVG=/c/Users/Chris/wazuh414-vagrant
export SENSORVG=$BENCH/lab/linux-sensor
export RUN_ID="wazuh-$(date -u +%Y%m%dT%H%M%SZ)"     # assign ONCE at section 8; reuse verbatim
export CAL_TS="$(date -u +%Y%m%dT%H%M%SZ)"            # assign ONCE at section 7
```

PowerShell:

```powershell
$BENCH    = "<HOST_USER_HOME>\Documents\shadowmatrix\wazuh-benchmark"
$MGRVG    = "<HOST_USER_HOME>\wazuh414-vagrant"
$SENSORVG = "$BENCH\lab\linux-sensor"
$VBM      = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$UTC      = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
```

Helper: run a command on a guest and capture byte-exact output to a host file (Git Bash):

```bash
mgr()    { (cd "$MGRVG"    && vagrant ssh -c "$1" -- -T); }
sensor() { (cd "$SENSORVG" && vagrant ssh -c "$1" -- -T); }
# pull a whole directory off a guest as a tarball (self-verifying: checksums are checked after)
pull_dir_mgr()    { mgr    "sudo tar czf - -C '$1' . | base64 -w0" | base64 -di | tar xzf - -C "$2"; }
pull_dir_sensor() { sensor "sudo tar czf - -C '$1' . | base64 -w0" | base64 -di | tar xzf - -C "$2"; }
```

Push a file to a guest: `vagrant upload <host-path> <guest-path>` from the guest's Vagrant project directory.

**Script CLI flags.** `CONTRACT.md` fixes file names and locations but not per-script argument names. Every flag below was taken from the shipped script's `--help` / parameter block (adapter, exporter, scorer, summariser, `record_environment.sh`, `snapshot-manager.ps1`, `deploy-ruleset.sh`, `rollback-ruleset.sh`). If a script changes, re-run its `--help` and correct this runbook; never change a contract path or identifier to fit a flag.

**Lab secrets on the sensor.** `lab/linux-sensor/provision.sh` writes `/opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh` (root:root 0600) exporting `SM_W2_PASSWORD` (the `lab_reader` PostgreSQL password, mandatory: the container enforces `scram-sha-256`) plus `SM_W2_TABLE`, `SM_W2_CONTAINER`, `SM_W1_PROXY_URL`, `SM_W3_SERVER`, `SM_W3_PORT`. Every family script and `run_trials.py` invocation on the sensor therefore runs **as root with that file sourced**: `sudo bash -c '. /opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh && <cmd>'`. Running as `vagrant` without it makes every W2 trial fail authentication. Never copy the file or its contents into `results/`.

**The cyberwarrior rule.** Nowhere in this runbook is the agent `cyberwarrior` (ID 001) configured, queried, restarted, or targeted. Where its name appears it is only inside an exclusion filter or an assertion that it is absent. Keep it that way.

---

## 0a. Lessons recorded during the 2026-09-10 execution (read before repeating)

- `vagrant upload` from Git Bash: ALWAYS use a guest path relative to the guest home (`shadowmatrix-deploy/lists/x`), never `/home/vagrant/...` (MSYS rewrites absolute paths to `C:/Program Files/Git/...` and the upload lands on the host).
- Any file edited with Python on Windows must be written with `newline="
"`; check `grep -c $'
' file` before uploading shell scripts (CRLF breaks `set -o pipefail`).
- The runner's `--families-dir` is the directory that CONTAINS `families/` (the manifest commands are `families/wN.sh ...`), i.e. `--families-dir interactions`.
- The stock wazuh-agent ossec.conf already collects `/var/log/audit/audit.log`; the agent fragment must not add it again.
- Empty CDB lists are not deployed (Wazuh API rejects zero-byte lists); `deploy-ruleset.sh` skips them.
- `wazuh-analysisd -t` on 4.14.7 compiles `.cdb` files; ownership is normalised by the deploy script.
- Stock FIM rules 551/552 do not exist in 4.14.7; W4 parent is `550,553,554`.
- The manager VM must be NTP-synchronised (`systemctl start systemd-timesyncd`; check `timedatectl timesync-status` Offset) BEFORE any measured run. On 2026-09-10 it was not, lagged the sensor by 1.4 s and forced an abort of run 1. The scorer's window start carries the 2 s clock tolerance; the end does not.

## 1. Host preflight

**HOST-PS**

```powershell
# versions (record in environment.json)
& $VBM --version                        # expect 7.2.x
vagrant --version                       # expect Vagrant 2.4.9
python --version                        # expect Python 3.12.x
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version
# free disk on the drive holding VMs and the workspace; STOP if < 10 GB, need >= 15 GB to start
Get-PSDrive C | Select-Object @{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}}
# host-only adapter must exist
& $VBM list hostonlyifs | Select-String -Pattern 'Name:|IPAddress'
# address-conflict check: 192.168.56.24 must NOT answer before the sensor exists
Test-Connection -ComputerName 192.168.56.24 -Count 2 -Quiet    # expect False
# manager VM present and its snapshots
& $VBM list vms
& $VBM snapshot wazuh-4-14-dev list
```

**HOST-GB**

```bash
cd "$BENCH" && ls
python -m unittest discover -s adapter/tests -v          # adapter unit tests must pass before anything else
git -C "$BENCH" rev-parse HEAD 2>/dev/null || echo "no git repo yet (record 'none')"
```

---

## 2. Snapshot the manager (before ANY manager change)

Design section 8; PROTOCOL Gate A. The VM must be powered off cleanly first.

**HOST-PS**

```powershell
Set-Location $MGRVG
vagrant status                                          # note current state
vagrant halt                                            # clean power-off; wait for it to finish
& $VBM showvminfo wazuh-4-14-dev --machinereadable | Select-String '^VMState='   # expect "poweroff"

# preferred: the packaged script. Take mode has NO parameters: it refuses if free space < 10 GB,
# runs vagrant halt, takes the snapshot, lists snapshots, runs vagrant up, and transcribes to
# results\baseline\snapshot-<UTC>.log (so skip the manual 'vagrant halt' above if you use it).
powershell -NoProfile -ExecutionPolicy Bypass -File "$BENCH\lab\wazuh-manager\snapshot-manager.ps1"
# -ListOnly prints the snapshot list; -DryRun prints the commands without running them.

# fallback, if the script is unavailable (same name pattern, same effect):
$SNAP = "pre-shadowmatrix-wazuh-benchmark-$UTC"
& $VBM snapshot wazuh-4-14-dev take $SNAP --description "Pre-change snapshot for ShadowMatrix Wazuh benchmark (powered off cleanly)"
& $VBM snapshot wazuh-4-14-dev list | Tee-Object -FilePath "$BENCH\results\baseline\snapshot-list-$UTC.txt"

vagrant up                                              # bring manager back
vagrant ssh -c "sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard" -- -T   # expect active x3
```

Write the exact snapshot name into PROTOCOL A5. `snapshot-manager.ps1` parameters are `-Restore <name>`, `-IAcknowledgeEvidenceExported`, `-ListOnly`, `-DryRun`, `-MinFreeGB`, `-VmName`, `-VagrantProject`, `-LogDir` (there is no `-Action`/`-Name`); see `lab/wazuh-manager/README.md`.

---

## 3. Back up manager configuration with hashes

**HOST-GB**

```bash
cd "$MGRVG"
# the manager scripts source common.sh from their own directory: upload the WHOLE config/manager/ directory
vagrant ssh -c "mkdir -p /home/vagrant/shadowmatrix-manager" -- -T
for f in "$BENCH"/config/manager/*.sh; do vagrant upload "$f" "/home/vagrant/shadowmatrix-manager/$(basename "$f")"; done
mgr "sudo bash /home/vagrant/shadowmatrix-manager/backup-manager-config.sh" | tee "$BENCH/results/baseline/backup-manager-config.log"
# it prints BACKUP_DIR=/var/ossec/backup-shadowmatrix/<UTC> containing var-ossec-etc.tar.gz + .sha256; pull it to the host:
BASE_BACKUP_DIR="$(awk -F= '/^BACKUP_DIR=/{print $2}' "$BENCH/results/baseline/backup-manager-config.log")"; echo "$BASE_BACKUP_DIR"
mkdir -p "$BENCH/results/baseline/manager-config-backup"
pull_dir_mgr "$BASE_BACKUP_DIR" "$BENCH/results/baseline/manager-config-backup"
(cd "$BENCH/results/baseline/manager-config-backup" && sha256sum -c var-ossec-etc.tar.gz.sha256)
# also record the live ossec.conf hash and the current ruleset block
mgr "sudo sha256sum /var/ossec/etc/ossec.conf"
mgr "sudo sed -n '/<ruleset>/,/<\/ruleset>/p' /var/ossec/etc/ossec.conf"
```

---

## 4. Provision and enrol the sensor

Design section 8; PROTOCOL Gate B.

**HOST-GB**

```bash
cd "$SENSORVG"
vagrant box list | grep 'bento/ubuntu-24.04'          # expect 202510.26.0 already present
vagrant up 2>&1 | tee "$BENCH/results/calibration/provision-$(date -u +%Y%m%dT%H%M%SZ).log"
vagrant status                                          # running
```

**SENSOR** (run each; expected results in comments)

```bash
sensor "hostname; ip -4 addr show | grep 192.168.56"                 # shadowmatrix-linux-sensor, 192.168.56.24
sensor "date -u; timedatectl | grep -E 'Time zone|synchronized'"     # UTC
sensor "dpkg -l wazuh-agent | tail -1"                                # 4.14.7-1
sensor "sudo systemctl is-active wazuh-agent auditd named docker"    # active x4 (bind9 service is named 'named' on Ubuntu 24.04)
sensor "sudo grep -E '<address>|<port>|<protocol>' /var/ossec/etc/ossec.conf | head -5"   # 192.168.56.21, 1514
sensor "sudo /var/ossec/bin/wazuh-control status"                    # all daemons running
sensor "sudo docker ps --format '{{.Image}} {{.Ports}}'"             # localstack/localstack:4.14.0 127.0.0.1:4566, nginx:1.27-alpine 127.0.0.1:18080, postgres:16-alpine 127.0.0.1:15432
sensor "sudo ss -ltnp | grep -E ':(4566|18080|15432|1053) '"         # every bind must be 127.0.0.1 or 192.168.56.24 (1053 only); NO 0.0.0.0 or *
sensor "ls -la /opt/shadowmatrix-wazuh-lab/fim /opt/shadowmatrix-wazuh-lab/audit /opt/shadowmatrix-wazuh-lab/logs/*"
sensor "sudo auditctl -l | grep shadowmatrix_read"                   # audit rule loaded with the key
sensor "dig @127.0.0.1 -p 1053 +short vault-backup.shadow.test"      # answers (authoritative)
sensor "sudo docker image inspect localstack/localstack:4.14.0 nginx:1.27-alpine postgres:16-alpine --format '{{.RepoDigests}}'"   # record digests
```

**MGR**: confirm the agent is Active. This lists all agents; that is unavoidable. Do not act on ID 001.

```bash
mgr "sudo /var/ossec/bin/agent_control -l"
# expected to include:  ID: 00X, Name: shadowmatrix-linux-sensor, IP: 192.168.56.24, Active
# ID: 001, Name: cyberwarrior will also be listed. Leave it alone.
```

Record the sensor's agent ID (it is NOT 001): `SENSOR_AGENT_ID=____`.

---

## 5. Compile the plan

Design section 6; PROTOCOL C1-C5.

**HOST-GB**

```bash
cd "$BENCH"
python adapter/compile_plan_to_wazuh.py --help          # flags below are from this output
# --out is a DIRECTORY: it writes <out>/cdb/*, <out>/rules/shadowmatrix_rules.xml, <out>/rules/logtest-samples/*,
# <out>/compile-report.json (the only file with timestamps) and <out>/checksums.sha256.
# --check-determinism compiles twice to temp dirs and compares hashes before writing (exit 3 on mismatch) = Gate C5.
# The schemas are located automatically (schemas/minimal-plan-wazuh-v1.schema.json, schemas/trial-manifest-v1.schema.json);
# the plain flag --schema only adds jsonschema-package validation when that package is installed (it is not, stdlib only).
python adapter/compile_plan_to_wazuh.py \
  --plan inputs/minimal-plan.json \
  --trial-manifest inputs/trial-manifest.json \
  --profile adapter/calibration-profile.json \
  --out config \
  --check-determinism
echo "exit=$?"                                          # must be 0 (2 = validation error, 3 = determinism failed, 4 = usage)

ls -la config/cdb/ config/rules/ config/rules/logtest-samples/   # six lists (some may be empty) + compiled-asset-manifest.json; rules + samples
ls -la config/compile-report.json config/checksums.sha256
cat config/cdb/shadowmatrix-filepaths config/cdb/shadowmatrix-cloud-resources config/cdb/shadowmatrix-databases config/cdb/shadowmatrix-hostnames

# Gate C1 provenance: the compile report must describe THIS plan (not a fixture), and the compiled manifest must carry its hash
python - <<'PY'
import json, hashlib
plan_sha = hashlib.sha256(open("inputs/minimal-plan.json","rb").read()).hexdigest()
rep = json.load(open("config/compile-report.json"))["inputs"]["plan"]
man = json.load(open("config/cdb/compiled-asset-manifest.json"))
ok = rep["sha256"] == plan_sha == man["planSha256"] and rep["path"].replace("\\","/").endswith("/inputs/minimal-plan.json")
print("plan sha256", plan_sha); print("compile-report plan", rep); print("compiled-asset-manifest planSha256", man["planSha256"])
print("PROVENANCE", "OK" if ok else "MISMATCH - recompile before continuing")
PY

# Gate C4: control assets must be absent from every list (every grep must print 0)
for v in 'shadowmatrix-public-assets/readme.txt' 'control_app_config' 'intranet-wiki.shadow.test' \
         '/opt/shadowmatrix-wazuh-lab/fim/control-notes.txt' '/opt/shadowmatrix-wazuh-lab/audit/control-readme.txt'; do
  printf '%-60s ' "$v"; grep -rc -- "$v" config/cdb/ | awk -F: '{s+=$2} END{print s+0}'
done

# Gate C5: determinism; --check-determinism above already printed "determinism check: PASS". Independent confirmation:
(cd config && sha256sum -c checksums.sha256)           # all OK
sha256sum config/cdb/shadowmatrix-* config/rules/shadowmatrix_rules.xml > /tmp/compile1.sha256
python adapter/compile_plan_to_wazuh.py --plan inputs/minimal-plan.json --trial-manifest inputs/trial-manifest.json \
  --profile adapter/calibration-profile.json --out config
sha256sum -c /tmp/compile1.sha256                      # all OK
```

Record compile time from `config/compile-report.json` (kept separate from deploy time).

---

## 6. Deploy the ruleset to the manager

Design section 6; PROTOCOL C6. CDB lists load only when `wazuh-analysisd` starts, so a manager restart is part of every deploy.

**HOST-GB**

```bash
cd "$MGRVG"
# Deploy directory layout REQUIRED by deploy-ruleset.sh (config/manager/README.md): lists/ rules/ [decoders/] logtest-samples/
# (the preflight dies on a missing lists/ or logtest-samples/; the directory is NOT called cdb/)
DEPLOY=/home/vagrant/shadowmatrix-deploy
vagrant ssh -c "rm -rf $DEPLOY && mkdir -p $DEPLOY/lists $DEPLOY/rules $DEPLOY/decoders $DEPLOY/logtest-samples" -- -T
for f in "$BENCH"/config/cdb/shadowmatrix-*; do vagrant upload "$f" "$DEPLOY/lists/$(basename "$f")"; done
vagrant upload "$BENCH/config/rules/shadowmatrix_rules.xml" $DEPLOY/rules/shadowmatrix_rules.xml
[ -f "$BENCH/config/decoders/shadowmatrix_decoders.xml" ] && vagrant upload "$BENCH/config/decoders/shadowmatrix_decoders.xml" $DEPLOY/decoders/shadowmatrix_decoders.xml
# logtest samples: before calibration, the adapter's Format A samples (config/rules/logtest-samples/*.log);
# after calibration ALSO upload the real captured lines (results/calibration/$CAL_TS/*/logtest-sample-*.log, section 7.4).
for f in "$BENCH"/config/rules/logtest-samples/*.log; do vagrant upload "$f" "$DEPLOY/logtest-samples/$(basename "$f")"; done
# manager scripts (all of them: they source common.sh and deploy calls backup-manager-config.sh from its own directory)
vagrant ssh -c "mkdir -p /home/vagrant/shadowmatrix-manager" -- -T
for f in "$BENCH"/config/manager/*.sh; do vagrant upload "$f" "/home/vagrant/shadowmatrix-manager/$(basename "$f")"; done
mgr "ls -R $DEPLOY; ls /home/vagrant/shadowmatrix-manager"

DEPLOY_LOG="$BENCH/results/calibration/deploy-$(date -u +%Y%m%dT%H%M%SZ).log"
mgr "sudo bash /home/vagrant/shadowmatrix-manager/deploy-ruleset.sh $DEPLOY" 2>&1 | tee "$DEPLOY_LOG"
# the script prints the backup it took first: "backup at /var/ossec/backup-shadowmatrix/<UTC> (rollback: ...)". Keep it:
BACKUP_DIR="$(grep -oE '/var/ossec/backup-shadowmatrix/[0-9TZ]+' "$DEPLOY_LOG" | head -n 1)"; echo "BACKUP_DIR=$BACKUP_DIR"   # needed by 7.6 and 14
# deploy-report-<UTC>/ (deployed-files.sha256, ruleset-block.xml, analysisd-t.log, logtest-*.txt, logtest-results.tsv, timing.txt) is written inside $DEPLOY:
REPORT_DIR="$(mgr "ls -d $DEPLOY/deploy-report-* | tail -n 1")"; echo "$REPORT_DIR"
mkdir -p "$BENCH/results/calibration/$(basename "$REPORT_DIR")" && pull_dir_mgr "$REPORT_DIR" "$BENCH/results/calibration/$(basename "$REPORT_DIR")"
```

If deploy fails in step 5 (`wazuh-logtest` samples) **before** calibration, that is expected for an uncalibrated profile: the manager was not restarted and the script prints the exact rollback command. Run it, then do 7.1-7.3 first (archives capture decoded events without any ShadowMatrix rule), update the profile (7.5), and come back here. Do not edit rules, lists or samples by hand to make the check pass.

Expected inside the deploy script's output (verify manually if the script is terse):

```bash
mgr "sudo ls -la /var/ossec/etc/lists/ | grep shadowmatrix"                 # both 'shadowmatrix-<x>' and 'shadowmatrix-<x>.cdb'
mgr "sudo grep -n 'etc/lists/shadowmatrix' /var/ossec/etc/ossec.conf"       # one <list> per list inside <ruleset>
mgr "sudo ls -la /var/ossec/etc/rules/shadowmatrix_rules.xml"
mgr "sudo /var/ossec/bin/wazuh-analysisd -t; echo analysisd-test-exit=\$?"  # configuration test, expect 0
mgr "sudo systemctl is-active wazuh-manager && sudo /var/ossec/bin/wazuh-control status | grep analysisd"
mgr "sudo tail -n 50 /var/ossec/logs/ossec.log | grep -iE 'error|critical|list' || true"
```

Record deploy time (from the script or from the log's first/last timestamps) separately from compile time.

---

## 7. Calibration

Design section 10; PROTOCOL C7-C14. One temporary event per family. Everything goes under `results/calibration/$CAL_TS/`. Nothing here is ever a measured result.

### 7.1 Enable archives on the manager (calibration only)

Archives make every received event visible even when no rule fires, which is how you learn the decoder and field names. Turn it on for calibration and off again before the measured run; both changes are inside the snapshot and rollback scope.

```bash
mgr "sudo grep -n 'logall_json' /var/ossec/etc/ossec.conf"
mgr "sudo sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' /var/ossec/etc/ossec.conf && sudo systemctl restart wazuh-manager"
mgr "sudo grep -n 'logall_json' /var/ossec/etc/ossec.conf"                 # yes
mkdir -p "$BENCH/results/calibration/$CAL_TS"
```

### 7.2 Stage the family scripts on the sensor

```bash
cd "$SENSORVG"
vagrant ssh -c "mkdir -p /home/vagrant/wazuh-benchmark/interactions/families /home/vagrant/wazuh-benchmark/inputs /home/vagrant/wazuh-benchmark/config/cdb" -- -T
for f in "$BENCH"/interactions/families/w*.sh; do vagrant upload "$f" "/home/vagrant/wazuh-benchmark/interactions/families/$(basename "$f")"; done
vagrant upload "$BENCH/interactions/run_trials.py" /home/vagrant/wazuh-benchmark/interactions/run_trials.py
vagrant upload "$BENCH/inputs/trial-manifest.json" /home/vagrant/wazuh-benchmark/inputs/trial-manifest.json
vagrant upload "$BENCH/config/cdb/compiled-asset-manifest.json" /home/vagrant/wazuh-benchmark/config/cdb/compiled-asset-manifest.json
sensor "chmod +x /home/vagrant/wazuh-benchmark/interactions/families/*.sh; ls -la /home/vagrant/wazuh-benchmark/interactions/families"
sensor "sudo test -s /opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh && echo lab-env present || echo 'lab-env MISSING: re-run provisioning'"
sensor "sudo bash -c '. /opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh && test -n \"\$SM_W2_PASSWORD\" && echo SM_W2_PASSWORD set'"   # must print 'set'; never print the value
```

Helper used from here on: run a command on the sensor as root with the lab environment loaded (section 0), from the staged repository copy:

```bash
sensor_lab() { sensor "sudo bash -c '. /opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh && cd /home/vagrant/wazuh-benchmark && $1'"; }
```

(If the sensor `Vagrantfile` already syncs the repository into the guest, use that path instead and note it in `environment.json`.)

### 7.3 One calibration event per family

For each family, note the UTC time, fire the **positive** command once, wait ~15 s, then capture (a) the raw endpoint record and (b) the matching `archives.json` and `alerts.json` lines from the manager.

```bash
cal_capture() {   # $1 family, $2 raw-log path on sensor, $3 grep pattern for the asset in raw log
  local fam=$1 raw=$2 pat=$3 d="$BENCH/results/calibration/$CAL_TS/$fam"; mkdir -p "$d"
  date -u +%FT%TZ > "$d/fired-at-utc.txt"
  sensor_lab "bash interactions/families/$(echo $fam | tr A-Z a-z).sh positive; echo exit=\$?" | tee "$d/command-output.txt"
  grep -q '^exit=0$' "$d/command-output.txt" || echo "!! $fam positive command FAILED (see command-output.txt): fix the lab, not the rules; Gate C is not passable with a failing family"
  sleep 15
  sensor "sudo grep -F -- '$pat' $raw | tail -n 5" > "$d/raw-endpoint-record.txt"
  mgr "sudo grep -F -- '$pat' /var/ossec/logs/archives/archives.json | tail -n 5" > "$d/archives.jsonl"
  mgr "sudo grep -F -- '$pat' /var/ossec/logs/alerts/alerts.json   | tail -n 5" > "$d/alerts.jsonl"
  echo "--- $fam: archives lines=$(wc -l < "$d/archives.jsonl") alerts lines=$(wc -l < "$d/alerts.jsonl")"
}
cal_capture W1 /opt/shadowmatrix-wazuh-lab/logs/proxy/access.json      '/shadowmatrix-finance-decoy/acquisition-plan.pdf'
cal_capture W2 "/opt/shadowmatrix-wazuh-lab/logs/postgres/*.json"      'decoy_finance_ledger'
cal_capture W3 /opt/shadowmatrix-wazuh-lab/logs/named/query.log        'vault-backup.shadow.test'
cal_capture W4 /var/ossec/logs/ossec.log                               'decoy-payroll-2026.xlsx'
cal_capture W5 /var/log/audit/audit.log                                'decoy-ssh-backup.key'
# Gate C smoke check: every family's positive AND control command must exit 0 (with lab-env loaded, as the runner will run them).
# W2 in particular fails with 'password authentication failed' whenever SM_W2_PASSWORD is not exported.
for f in w1 w2 w3 w4 w5; do for c in positive control; do
  printf '%-3s %-8s ' "$f" "$c"; sensor_lab "bash interactions/families/$f.sh $c >/dev/null 2>&1; echo exit=\$?"
done; done | tee "$BENCH/results/calibration/$CAL_TS/family-smoke-check.txt"      # every line exit=0
```

For each `archives.jsonl` line, read `decoder.name`, the `data.*` keys (and `predecoder`), and any `rule.id`. That is what goes into `adapter/calibration-profile.json` for that family. Pretty-print with `python -m json.tool`. The initial guesses to confirm or replace are in `CONTRACT.md` section 5.

Calibration checklist (items reviewers flagged as provable ONLY with a live Wazuh; each must be recorded in `adapter/calibration-profile.json` notes and in `results/calibration/$CAL_TS/`):

- W2 label: `deploy-ruleset.sh` injects `shadowmatrix_sensor` into the W2 logtest sample, so a logtest PASS proves nothing about the `<localfile><label>`. Take the real PostgreSQL line from `archives.jsonl`, confirm whether the key is `shadowmatrix_sensor` or `labels.shadowmatrix_sensor`, replace the W2 `logtestSamples` with that line, then remove the injection from `deploy-ruleset.sh`.
- W3 decoder: `archives.jsonl` must show `decoder.name == shadowmatrix-bind9-querylog` and `data.url == vault-backup.shadow.test`; the custom decoder must have been deployed (section 6). Fallback path in 15.4.
- W4 repeat modifications: run `families/w4.sh positive` at least 3 times in a row (it modifies the same file twice per run) and keep every `alerts.jsonl` record; rule 110130 must fire on every modification, and the observed parent `rule.id` values (550/551/552/553/554) go into the profile notes.
- W5 enriched auditd: Ubuntu 24.04 writes enriched records (`subj=`, `` trailer). Take the agent-joined W5 line from `archives.jsonl`, confirm in `wazuh-logtest` Phase 2 that `audit.key` is exactly `shadowmatrix_read` and `audit.file.name` is the absolute path, and replace the W5 `logtestSamples`. If the key carries a trailer, loosen the profile regex to `^shadowmatrix_read` or set `log_format = RAW` in `/etc/audit/auditd.conf`.
- Provenance (PROTOCOL C1): after the final recompile, `python -c "import json;print(json.load(open('config/compile-report.json'))['inputs']['plan']['sha256'])"` must equal `sha256sum inputs/minimal-plan.json` (the adapter unit test `TestCommittedConfigProvenance` checks the same).

### 7.4 Test the rule with wazuh-logtest

Take the exact raw endpoint line from each `raw-endpoint-record.txt` and feed it to `wazuh-logtest` on the manager. Save the transcript.

```bash
for fam in W1 W2 W3 W4 W5; do
  d="$BENCH/results/calibration/$CAL_TS/$fam"
  head -n 1 "$d/raw-endpoint-record.txt" > /tmp/sample.log
  (cd "$MGRVG" && vagrant upload /tmp/sample.log /tmp/shadowmatrix-sample.log)
  mgr "sudo /var/ossec/bin/wazuh-logtest -q < /tmp/shadowmatrix-sample.log" | tee "$d/wazuh-logtest.txt"
done
# keep each captured positive line as a deploy-ruleset.sh Format A sample (<family>-<sensor>-positive.log, config/manager/README.md)
# so the redeploy in 7.5/7.6 tests the REAL line; sensor names from CONTRACT section 3:
for pair in W1:localstack_proxy_json W2:postgresql_jsonlog W3:bind9_querylog W5:linux_auditd; do
  fam=${pair%%:*}; sensor_name=${pair#*:}
  head -n 1 "$BENCH/results/calibration/$CAL_TS/$fam/raw-endpoint-record.txt" > "$BENCH/results/calibration/$CAL_TS/$fam/logtest-sample-$fam-$sensor_name-positive.log"
done   # W4 (wazuh_fim) is not replayable; deploy-ruleset.sh skips it with a warning
```

Expected: `**Phase 3: Completed filtering (rules).` with `id: '1101xx'` in the family's range and `groups: ['shadowmatrix', 'deception_asset', ...]`. Note: W4 (syscheck) and W5 (auditd via the agent) events cannot always be replayed faithfully through `wazuh-logtest` because they arrive pre-decoded from the agent; for those, the `alerts.jsonl` line captured in 7.3 is the proof and `wazuh-logtest` is run on a synthetic line in the same shape.

### 7.5 Update the profile, recompile, redeploy, re-test

Edit **only** `adapter/calibration-profile.json` (decoder name, parent rule / `if_sid` / `if_group`, list field name, any canonicalisation revision). Then repeat sections 5 and 6 (in 6, also upload the `logtest-sample-*.log` files from 7.4 into `$DEPLOY/logtest-samples/`, dropping the `logtest-sample-` prefix so the name is `<family>-<sensor>-positive.log`), and repeat 7.3-7.4 for any family that changed. Keep the diff:

```bash
cd "$BENCH" && git diff -- adapter/calibration-profile.json > "results/calibration/$CAL_TS/calibration-profile.diff" 2>/dev/null || cp adapter/calibration-profile.json "results/calibration/$CAL_TS/calibration-profile.final.json"
```

### 7.6 Test rollback (Gate C12), then redeploy

```bash
echo "$BACKUP_DIR"    # from section 6 (the backup deploy-ruleset.sh took); rollback-ruleset.sh REQUIRES it as its argument
mgr "sudo bash /home/vagrant/shadowmatrix-manager/rollback-ruleset.sh $BACKUP_DIR" 2>&1 | tee "$BENCH/results/calibration/$CAL_TS/rollback-test.log"
mgr "sudo grep -c 'etc/lists/shadowmatrix' /var/ossec/etc/ossec.conf; sudo ls /var/ossec/etc/lists/ | grep -c shadowmatrix; sudo ls /var/ossec/etc/rules/ | grep -c shadowmatrix"   # 0 0 0
mgr "sudo systemctl is-active wazuh-manager"                                    # active
# now redeploy for the run (section 6 again)
```

### 7.7 Disable archives before the measured run

```bash
mgr "sudo sed -i 's#<logall_json>yes</logall_json>#<logall_json>no</logall_json>#' /var/ossec/etc/ossec.conf && sudo systemctl restart wazuh-manager && sudo grep -n logall_json /var/ossec/etc/ossec.conf"
```

Sign PROTOCOL Gate C. From here, `calibration-profile.json`, the rules, the lists, and `alertWindowSeconds` are frozen.

---

## 8. Pre-run recording and health (Gate D)

**HOST-GB**

```bash
export RUN_ID="wazuh-$(date -u +%Y%m%dT%H%M%SZ)"; echo "$RUN_ID"      # write it into PROTOCOL D1
mkdir -p "$BENCH/results/measured/$RUN_ID" && ls -A "$BENCH/results/measured/$RUN_ID" | wc -l    # 0

# clocks before (tolerance 2 s)
date -u +%FT%TZ; mgr "date -u +%FT%TZ; timedatectl | grep -E 'Time zone|synchronized'"; sensor "date -u +%FT%TZ; timedatectl | grep -E 'Time zone|synchronized'"

# environment recording (the script prints JSON; it runs pieces on each machine; see its --help)
bash "$BENCH/experiment/record_environment.sh" --help
# --phase is REQUIRED: 'all' runs the host phase locally and the manager/sensor phases through vagrant ssh (as root, script piped on stdin), then merges
bash "$BENCH/experiment/record_environment.sh" --phase all --run-id "$RUN_ID" -o "$BENCH/results/measured/$RUN_ID/environment.json" 2>&1 | tee "$BENCH/results/measured/$RUN_ID/record-environment.log"
python -m json.tool "$BENCH/results/measured/$RUN_ID/environment.json" | head -n 40    # phases host, manager, sensor all present

# health
mgr "sudo /var/ossec/bin/agent_control -l"                                         # sensor Active (cyberwarrior listed, untouched)
mgr "sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard; sudo ss -ltn | grep -E ':(443|1514|1515|9200|55000) '"   # active x3; all listeners up
# optional indexer cluster health (needs the indexer admin credential from the manager install record; never paste it into results):
# mgr "curl -sk -u admin:<indexer-admin-password> https://127.0.0.1:9200/_cluster/health"   # expect "status":"green" (or "yellow" on a single node)
curl -sk -o /dev/null -w '%{http_code}\n' https://192.168.56.21/                   # 200 or 302 = dashboard up

# hashes of frozen inputs
sha256sum "$BENCH"/inputs/minimal-plan.json "$BENCH"/inputs/trial-manifest.json "$BENCH"/adapter/calibration-profile.json \
          "$BENCH"/config/cdb/shadowmatrix-* "$BENCH"/config/rules/shadowmatrix_rules.xml | tee "$BENCH/results/measured/$RUN_ID/inputs.sha256"
grep -E '"seed"|alertWindowSeconds' "$BENCH/inputs/trial-manifest.json"           # 20260910, 60
# the compiled lists must descend from THIS plan (same check as section 5; the fixture-compiled tree is not acceptable here)
python -c "import json,hashlib;p=hashlib.sha256(open('$BENCH/inputs/minimal-plan.json','rb').read()).hexdigest();r=json.load(open('$BENCH/config/compile-report.json'))['inputs']['plan']['sha256'];m=json.load(open('$BENCH/config/cdb/compiled-asset-manifest.json'))['planSha256'];print('PROVENANCE', 'OK' if p==r==m else 'MISMATCH: STOP')"
# rotation guard: Wazuh rotates alerts.json at 00:00 UTC and the measured run takes ~1 h 50 min (section 9).
# If fewer than 130 minutes remain before 00:00 UTC: STOP and start after midnight (belt and braces; the exporter also detects a coverage gap).
python -c "import datetime as d;n=d.datetime.now(d.timezone.utc);m=(n+d.timedelta(days=1)).replace(hour=0,minute=0,second=0,microsecond=0);print('minutes until 00:00 UTC:',int((m-n).total_seconds()//60),'(need > 130)')"
```

Do not delete anything from `alerts.json`. The run window is marked by `runStart` in `trials.jsonl`. Do not start the run with fewer than 130 minutes left before 00:00 UTC (see the rotation guard above).

---

## 9. Measured run (Gate E)

Runs **on the sensor**. Warm-ups first (`Wn-WARMUP`, retained, unscored), then 100 seeded trials, one at a time, 60 s window each. Expect roughly 105 x (interaction + 60 s) ~ 1 h 50 min; do not interrupt.

The runner must run **as root with `lab-env.sh` sourced** (section 0): W4 writes under `/opt/shadowmatrix-wazuh-lab/fim` and W2 needs `SM_W2_PASSWORD`. Without it every W2 trial (warm-up, positive and control) exits non-zero and the run is invalid under E3/E5.

```bash
cd "$SENSORVG"
vagrant upload "$BENCH/inputs/trial-manifest.json" /home/vagrant/wazuh-benchmark/inputs/trial-manifest.json   # re-upload the frozen copy
sensor "cd /home/vagrant/wazuh-benchmark && python3 interactions/run_trials.py --help"
# last smoke check of the exact execution context (root + lab-env): both must print exit=0, otherwise STOP and fix the lab
sensor_lab "bash interactions/families/w2.sh positive >/dev/null 2>&1; echo w2-positive exit=\$?; bash interactions/families/w2.sh control >/dev/null 2>&1; echo w2-control exit=\$?"
# dry run: prints the derived order without executing or writing anything
sensor_lab "python3 interactions/run_trials.py --manifest inputs/trial-manifest.json --run-id $RUN_ID --dry-run" | head -n 30
# the measured run (nohup inside the root shell so it survives the ssh session)
sensor_lab "mkdir -p results/measured/$RUN_ID && nohup python3 interactions/run_trials.py \
   --manifest inputs/trial-manifest.json --run-id $RUN_ID --out results/measured/$RUN_ID/trials.jsonl \
   > results/measured/$RUN_ID/run_trials.log 2>&1 & echo started pid=\$!"
```

Monitor without touching anything (files are root-owned, hence `sudo`):

```bash
sensor "sudo wc -l /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/trials.jsonl; sudo tail -n 2 /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/run_trials.log"
# after the first warm-up line appears (~90 s), confirm it exited 0. A non-zero warm-up means a broken family, not a detection result:
# stop the run NOW (sudo pkill -f run_trials.py), fix the lab, assign a NEW RUN_ID and restart section 8. Never resume or patch a run.
sensor "sudo head -n 1 /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/trials.jsonl | python3 -c \"import json,sys;t=json.loads(sys.stdin.readline());print(t['trialId'],t['expectedClass'],'exitStatus',t['exitStatus'])\""
```

When finished (105 lines = 5 warm-ups + 100 trials):

```bash
sensor "sudo wc -l /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/trials.jsonl"
sensor "sudo python3 -c \"import json,collections;c=collections.Counter();[c.update([(json.loads(l)['family'],json.loads(l)['expectedClass'])]) for l in open('/home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/trials.jsonl')];print(sorted(c.items()))\""
#  expect (Wn,'positive')=10, (Wn,'control')=10, (Wn,'warmup')=1 for n=1..5
sensor "sudo python3 -c \"import json;print(sum(1 for l in open('/home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/trials.jsonl') if json.loads(l)['exitStatus']!=0),'trials with non-zero exit')\""

# clocks after
date -u +%FT%TZ; mgr "date -u +%FT%TZ"; sensor "date -u +%FT%TZ"
```

Pull `trials.jsonl` to the host now (it is needed by the export on the manager and by the scorer):

```bash
sensor "sudo cat /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/trials.jsonl"       > "$BENCH/results/measured/$RUN_ID/trials.jsonl"
sensor "sudo cat /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/run_trials.log"     > "$BENCH/results/measured/$RUN_ID/run_trials.log"
sensor "sudo cat /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID/run-manifest.json"  > "$BENCH/results/measured/$RUN_ID/run-manifest.json"
wc -l "$BENCH/results/measured/$RUN_ID/trials.jsonl"
```

---

## 10. Export alerts on the manager (Gate F1-F3)

The export reads `/var/ossec/logs/alerts/alerts.json`, keeps verbatim lines whose timestamp falls in `[runStart-5s, lastWindowEnd+5s]`, drops `agent.name == "cyberwarrior"`, counts what it dropped, and writes `export-report.json` with the exact filter.

```bash
cd "$MGRVG"
vagrant ssh -c "mkdir -p /tmp/shadowmatrix-export/$RUN_ID" -- -T
vagrant upload "$BENCH/experiment/export_alerts.py"                 /tmp/shadowmatrix-export/export_alerts.py
vagrant upload "$BENCH/results/measured/$RUN_ID/trials.jsonl"       /tmp/shadowmatrix-export/$RUN_ID/trials.jsonl
mgr "python3 /tmp/shadowmatrix-export/export_alerts.py --help"
# flags: --alerts (repeatable, .gz ok) --trials --pad-seconds(5) --run-id(informational) --out --report; the run is identified by trials.jsonl
mgr "sudo python3 /tmp/shadowmatrix-export/export_alerts.py \
   --alerts /var/ossec/logs/alerts/alerts.json \
   --trials /tmp/shadowmatrix-export/$RUN_ID/trials.jsonl \
   --pad-seconds 5 --run-id $RUN_ID \
   --out    /tmp/shadowmatrix-export/$RUN_ID/raw-alerts.jsonl \
   --report /tmp/shadowmatrix-export/$RUN_ID/export-report.json"
mgr "cat /tmp/shadowmatrix-export/$RUN_ID/export-report.json"
```

Wazuh rotates `alerts.json` daily at 00:00 UTC (rotated files: `/var/ossec/logs/alerts/<yyyy>/<Mon>/ossec-alerts-<dd>.json[.gz]`). The exporter checks coverage: if no alert dated at or before the lower bound (`runStart-5s`) exists in its input it exits with status 3 (`COVERAGE GAP`; `export-report.json` is still written with `coverage.coversRunStart: false`). In that case rerun with the rotated file for the run's start date **first** and the live file second; `--alerts` is repeatable, `.gz` is accepted, files are read in the order given, lines stay verbatim, and every input path and SHA-256 is recorded under `alertsInputs` in `export-report.json`:

```bash
mgr "sudo ls -la /var/ossec/logs/alerts/ /var/ossec/logs/alerts/$(date -u +%Y)/$(date -u +%b)/"
mgr "sudo python3 /tmp/shadowmatrix-export/export_alerts.py \
   --alerts /var/ossec/logs/alerts/<yyyy>/<Mon>/ossec-alerts-<dd>.json.gz \
   --alerts /var/ossec/logs/alerts/alerts.json \
   --trials /tmp/shadowmatrix-export/$RUN_ID/trials.jsonl --pad-seconds 5 --run-id $RUN_ID \
   --out /tmp/shadowmatrix-export/$RUN_ID/raw-alerts.jsonl --report /tmp/shadowmatrix-export/$RUN_ID/export-report.json"
```

Note the rotation in the PROTOCOL Gate F notes. Never use `--allow-coverage-gap` unless the manager provably had no alerts at all before the run, and record why.

Pull to host and run the **cyberwarrior exclusion assertion** on the host copy:

```bash
mgr "sudo cat /tmp/shadowmatrix-export/$RUN_ID/raw-alerts.jsonl"   > "$BENCH/results/measured/$RUN_ID/raw-alerts.jsonl"
mgr "sudo cat /tmp/shadowmatrix-export/$RUN_ID/export-report.json" > "$BENCH/results/measured/$RUN_ID/export-report.json"
cd "$BENCH/results/measured/$RUN_ID"
wc -l raw-alerts.jsonl
grep -c '"name":"cyberwarrior"' raw-alerts.jsonl                    # MUST print 0
grep -c 'cyberwarrior' raw-alerts.jsonl                             # MUST print 0
python -c "import json;a=[json.loads(l) for l in open('raw-alerts.jsonl')];import collections;print(collections.Counter(x.get('agent',{}).get('name') for x in a))"
#  expect only 'shadowmatrix-linux-sensor' (and possibly 'wazuh414-dev' for manager-local events, which the scorer ignores)
python -c "import json;r=json.load(open('export-report.json'));print({k:r[k] for k in r if 'exclud' in k.lower() or 'count' in k.lower() or 'filter' in k.lower()})"
```

Write the excluded count into PROTOCOL F2. If either grep is non-zero, the export is invalid: do not score; fix the exporter, re-export, and re-assert.

---

## 11. Export ALL evidence to the host BEFORE any restore (Gate G1-G2)

Everything the run produced must be on the host now. Nothing in this section modifies a VM.

```bash
D="$BENCH/results/measured/$RUN_ID"; mkdir -p "$D/sensor-capture" "$D/manager-capture"
# sensor: runner outputs + lab logs of the window (raw endpoint telemetry, supporting evidence)
pull_dir_sensor /home/vagrant/wazuh-benchmark/results/measured/$RUN_ID "$D/sensor-capture"
pull_dir_sensor /opt/shadowmatrix-wazuh-lab/logs "$D/sensor-capture/lab-logs"
sensor "sudo cat /var/log/audit/audit.log" > "$D/sensor-capture/audit.log"
sensor "sudo /var/ossec/bin/wazuh-control info; dpkg -l wazuh-agent | tail -1; uname -r; sudo docker version --format '{{.Server.Version}}'; named -v; auditctl -v; sudo docker exec \$(sudo docker ps -qf ancestor=postgres:16-alpine) postgres --version" > "$D/sensor-capture/versions.txt"
# manager: deployed ruleset as actually installed, ossec.conf hash, versions
pull_dir_mgr /tmp/shadowmatrix-export/$RUN_ID "$D/manager-capture"
mgr "sudo sha256sum /var/ossec/etc/ossec.conf /var/ossec/etc/rules/shadowmatrix_rules.xml /var/ossec/etc/lists/shadowmatrix-* 2>/dev/null" > "$D/manager-capture/installed-ruleset.sha256"
mgr "sudo cat /var/ossec/etc/rules/shadowmatrix_rules.xml" > "$D/manager-capture/shadowmatrix_rules.installed.xml"
mgr "sudo sed -n '/<ruleset>/,/<\/ruleset>/p' /var/ossec/etc/ossec.conf" > "$D/manager-capture/ossec.conf.ruleset-block.xml"
mgr "cat /var/ossec/etc/ossec-init.conf 2>/dev/null || sudo /var/ossec/bin/wazuh-control info; uname -r; df -h /; free -m" > "$D/manager-capture/versions.txt"
# calibration tree is already on the host; confirm and separate
ls "$BENCH/results/calibration/$CAL_TS"; ls "$D"
diff <(ls "$BENCH/results/calibration/$CAL_TS") <(ls "$D") >/dev/null && echo "WARNING: same file names in calibration and measured; check for cross-contamination" || echo "calibration/measured directories distinct"
```

Also copy any dashboard screenshot into `$D/screenshots/` with a name ending in `.supporting.png`; they are illustrations only.

---

## 12. Score and summarise on the host (Gate F4-F7)

The scorer imports nothing from `adapter/`; verify before running.

```bash
cd "$BENCH"
grep -nE '^(import|from)' experiment/score_trials.py experiment/summarize.py     # must not mention adapter or compile_plan_to_wazuh or any planner module
python experiment/score_trials.py --help
python experiment/score_trials.py \
  --trials         "results/measured/$RUN_ID/trials.jsonl" \
  --alerts         "results/measured/$RUN_ID/raw-alerts.jsonl" \
  --manifest       inputs/trial-manifest.json \
  --asset-manifest config/cdb/compiled-asset-manifest.json \
  --out            "results/measured/$RUN_ID/scored.json"
python experiment/summarize.py --help
# --deploy-report: the deploy-report-<UTC>/ directory pulled in section 6 for the FINAL deploy actually used in the run
# (contains timing.txt with deploySeconds=/restartSeconds= and logtest-results.tsv; the directory, its timing.txt or a JSON file are accepted)
ls config/compile-report.json; ls -d "$BENCH"/results/calibration/deploy-report-*     # both must exist; every explicitly given path must exist or summarize.py exits non-zero
python experiment/summarize.py \
  --scored         "results/measured/$RUN_ID/scored.json" \
  --export-report  "results/measured/$RUN_ID/export-report.json" \
  --environment    "results/measured/$RUN_ID/environment.json" \
  --compile-report config/compile-report.json \
  --deploy-report  "$BENCH/results/calibration/deploy-report-<UTC of the final deploy>" \
  --out-json "results/measured/$RUN_ID/summary.json" \
  --out-md   "results/measured/$RUN_ID/summary.md"
cat "results/measured/$RUN_ID/summary.md"
grep -E 'Plan compilation|CDB/rule deployment' "results/measured/$RUN_ID/summary.md"   # both must be non-null before signing Gate F7 / D5
```

Copy TP/FN/TN/FP and failed-trial counts into PROTOCOL Gate F **unchanged**, evaluate the predeclared criterion, and write the diagnosis if it is not met. Do not re-score with altered linkage.

---

## 13. Checksums (Gate G3-G4)

```bash
cd "$BENCH/results/measured/$RUN_ID"
find . -type f ! -name checksums.sha256 -print0 | sort -z | xargs -0 sha256sum > checksums.sha256
sha256sum -c checksums.sha256 | grep -vc ': OK$' ; echo "^ lines not OK (must be 0)"
# repository-level manifest (excludes results/measured/*/checksums.sha256 recursion and the top-level file itself)
cd "$BENCH"
find . -type f ! -path './checksums.sha256' ! -path './.git/*' -print0 | sort -z | xargs -0 sha256sum > checksums.sha256
sha256sum -c checksums.sha256 | grep -vc ': OK$' ; echo "^ lines not OK (must be 0)"
```

PowerShell equivalent for a spot check: `Get-FileHash -Algorithm SHA256 "$BENCH\results\measured\$RUN_ID\raw-alerts.jsonl"`.

Update the README status line now (Gate G6).

---

## 14. Restore (ONLY after section 13 passed)

**HOST-GB**: sensor

```bash
cd "$SENSORVG" && vagrant destroy -f          # or 'vagrant snapshot save calibrated-<UTC>' first if you want to keep it
```

**HOST-PS**: manager, either rollback (config only) or full snapshot restore

```powershell
Set-Location $MGRVG
# option A: configuration rollback, VM keeps running; <backup-dir> is the BACKUP_DIR printed by the final deploy (section 6)
vagrant ssh -c "sudo bash /home/vagrant/shadowmatrix-manager/rollback-ruleset.sh /var/ossec/backup-shadowmatrix/<UTC> && sudo systemctl is-active wazuh-manager" -- -T
# option B: full snapshot restore. The script halts, restores and brings the VM back up itself; it REFUSES without the acknowledgement switch
powershell -NoProfile -ExecutionPolicy Bypass -File "$BENCH\lab\wazuh-manager\snapshot-manager.ps1" -Restore "pre-shadowmatrix-wazuh-benchmark-<UTC>" -IAcknowledgeEvidenceExported
# fallback: vagrant halt; & $VBM snapshot wazuh-4-14-dev restore "pre-shadowmatrix-wazuh-benchmark-<UTC>"; vagrant up
vagrant ssh -c "sudo grep -c 'etc/lists/shadowmatrix' /var/ossec/etc/ossec.conf; sudo /var/ossec/bin/agent_control -l" -- -T   # 0; agents listed as before
```

---

## 15. Troubleshooting

Each entry: symptom, where to look, what to try. Fixes applied during calibration are fine; any fix that changes rules, lists, profile, or window after Gate C means a new calibration cycle and a new `runId`.

### 15.1 Agent never connects (1515 / 1514, keys)

Symptom: `agent_control -l` shows the sensor `Never connected` or `Disconnected`; sensor `ossec.log` shows `Unable to connect to enrollment service` or `Waiting for server reply`.

```bash
sensor "sudo tail -n 40 /var/ossec/logs/ossec.log | grep -iE 'enroll|connect|key|1514|1515'"
sensor "nc -zv 192.168.56.21 1515; nc -zv 192.168.56.21 1514"            # both must succeed (TCP)
sensor "sudo grep -A4 '<enrollment>' /var/ossec/etc/ossec.conf; sudo grep -E '<address>|<port>|<protocol>' /var/ossec/etc/ossec.conf"
sensor "sudo cat /var/ossec/etc/client.keys"                              # must contain one line: <id> shadowmatrix-linux-sensor <ip|any> <key>
mgr    "sudo ss -ltn | grep -E ':(1514|1515) '; sudo systemctl is-active wazuh-manager; sudo tail -n 20 /var/ossec/logs/ossec.log | grep -iE 'authd|enroll'"
```

- Enrolment fails with a duplicate-name error: an earlier attempt registered the same name. On the manager: `sudo /var/ossec/bin/manage_agents -l` to find the stale `shadowmatrix-linux-sensor` entry and `sudo /var/ossec/bin/manage_agents -r <ID>` to remove **that ID only** (never 001), then on the sensor `sudo rm /var/ossec/etc/client.keys; sudo systemctl restart wazuh-agent`.
- Protocol mismatch: the agent's `<protocol>` must be `tcp` (manager `<remote>` connection is `secure`, TCP).
- Firewall: Ubuntu `ufw status` on the sensor should be inactive or allow outbound; the manager's firewall (if any) must accept 1514/1515 from 192.168.56.0/24.
- Wrong interface: the agent must reach `192.168.56.21`; check `ip route get 192.168.56.21` on the sensor picks the host-only adapter.
- Time: a large clock skew can break the TLS enrolment; check `date -u` on both.

### 15.2 CDB list not loaded (ruleset restart, .cdb missing)

Symptom: `wazuh-logtest` reaches the parent rule but the child ShadowMatrix rule never fires; `ossec.log` shows `Could not open cdb list` / `Error loading list`.

```bash
mgr "sudo ls -la /var/ossec/etc/lists/ | grep shadowmatrix"               # need BOTH 'shadowmatrix-x' and 'shadowmatrix-x.cdb'
mgr "sudo grep -n 'etc/lists/shadowmatrix' /var/ossec/etc/ossec.conf"     # a <list> per file inside <ruleset>, path relative to /var/ossec, no .cdb suffix
mgr "sudo grep -iE 'list|cdb' /var/ossec/logs/ossec.log | tail -n 20"
mgr "sudo grep -n '<list ' /var/ossec/etc/rules/shadowmatrix_rules.xml"   # lookup='match_key' and path matching the <list> entry, e.g. etc/lists/shadowmatrix-filepaths
```

- `.cdb` missing: the manager compiles lists at analysisd start. Restart it: `mgr "sudo systemctl restart wazuh-manager"` and re-list. If still missing, the list file has bad permissions (`chown wazuh:wazuh`, `chmod 660`) or a malformed line (each line must be `key:value`; blank trailing line is fine; no CRLF, check `file` output).
- Config edited but not applied: a `<list>` added to `ossec.conf` takes effect only after restart; `wazuh-analysisd -t` validates but does not load.
- Rule references a different path than `ossec.conf` declares (e.g. `etc/lists/shadowmatrix-filepaths` vs `etc/lists/shadowmatrix/filepaths`). They must be byte-identical.
- Key mismatch, not load failure: dump the list and compare with the decoded field value character by character (case, trailing dot, leading slash): `mgr "sudo cat /var/ossec/etc/lists/shadowmatrix-hostnames"`. Fix the canonicalisation in `calibration-profile.json` during calibration, never by hand-editing the list.

### 15.3 JSON log fields not decoded (W1, W2)

Symptom: `archives.json` shows the event with `decoder.name` empty or `json` but no `data.request_path` / `data.dbname` / `data.shadowmatrix_sensor`; or the whole line lands in `full_log` only.

```bash
sensor "sudo tail -n 2 /opt/shadowmatrix-wazuh-lab/logs/proxy/access.json | python3 -m json.tool"       # must be one JSON object per line
sensor "sudo ls -la /opt/shadowmatrix-wazuh-lab/logs/postgres/; sudo tail -n 1 /opt/shadowmatrix-wazuh-lab/logs/postgres/*.json | python3 -m json.tool"
sensor "sudo grep -B2 -A6 'shadowmatrix-wazuh-lab/logs' /var/ossec/etc/ossec.conf"   # each <localfile> needs <log_format>json</log_format>
mgr    "sudo grep -F 'shadowmatrix_sensor' /var/ossec/logs/archives/archives.json | tail -n 1 | python3 -m json.tool | head -60"
```

- `<log_format>` is `syslog` instead of `json`: the JSON decoder never runs. Fix in `config/agents/linux-agent.conf` fragment, restart `wazuh-agent`.
- The file is multi-line pretty JSON, not one object per line: nginx `log_format ... escape=json` must be single-line; PostgreSQL jsonlog already is.
- The agent cannot read the file: container-written logs are often `root:root 0640` or owned by a container UID. Make the log directory group-readable by `wazuh` (or `chmod o+r`), or run the agent's localfile as root (default).
- PostgreSQL label missing (`shadowmatrix_sensor` absent for W2): the `<label key="shadowmatrix_sensor">postgresql_jsonlog</label>` must sit **inside** that `<localfile>` block; labels arrive as a nested object and are addressed in rules as `<field name="shadowmatrix_sensor">`, not `data.shadowmatrix_sensor`. Calibration must confirm the exact field path Wazuh exposes (this is why it is a calibration item, C10).
- The JSON decoder flattens nested objects with dots (`request.path` -> `request.path`); the rule's `<field name>` and the list `field=` must use the flattened name exactly as shown in `archives.json`.
- Wildcard log path (`postgres/*.json`): the agent expands wildcards only on start; if the file was created after the agent started, restart the agent.

### 15.4 BIND query log silent (AppArmor)

Symptom: `dig @127.0.0.1 -p 1053 vault-backup.shadow.test` answers but `/opt/shadowmatrix-wazuh-lab/logs/named/query.log` never grows; `journalctl -u named` shows `permission denied` or `isc_file_openunique failed`.

```bash
sensor "sudo rndc querylog status 2>/dev/null; sudo rndc status | grep -i 'query logging'"     # must be ON
sensor "sudo journalctl -u named --since '10 min ago' | grep -iE 'query|permission|denied|apparmor' | tail -n 20"
sensor "sudo dmesg | grep -i 'apparmor.*named' | tail -n 5; sudo aa-status | grep -A2 named"
sensor "ls -la /opt/shadowmatrix-wazuh-lab/logs/named/; sudo named-checkconf"
```

- AppArmor: Ubuntu's `usr.sbin.named` profile allows writes only under `/var/log/named/**` and a few other paths. Add `/opt/shadowmatrix-wazuh-lab/logs/named/** rw,` to `/etc/apparmor.d/local/usr.sbin.named` and `sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.named`; then `sudo systemctl restart named`. (Provisioning should already do this; verify rather than assume.)
- Query logging not enabled: `named.conf.options` needs a `logging { channel querylog { file "/opt/shadowmatrix-wazuh-lab/logs/named/query.log" versions 3 size 20m; severity info; print-time yes; }; category queries { querylog; }; };` block, or run `sudo rndc querylog on` (not persistent). Check the file path in the config matches the contract exactly.
- Directory ownership: `chown bind:bind /opt/shadowmatrix-wazuh-lab/logs/named`.
- Wrong port: BIND listens on **1053**, not 53. `systemd-resolved` owns 53 on Ubuntu 24.04; the family script must query `@127.0.0.1 -p 1053` (or `@192.168.56.24 -p 1053`).
- Decoder side: the query log is a FILE channel with `print-time yes` and no syslog header, so the stock `named` decoder (anchored on `program_name ^named`) and every stock 121xx rule (including 12108) can NEVER match it. The shipped W3 path is therefore the custom decoder `config/decoders/shadowmatrix_decoders.xml` (`shadowmatrix-bind9-querylog`, fields `srcip,url,query_type`) with rule 110120 using `<decoded_as>shadowmatrix-bind9-querylog</decoded_as>`. That file MUST be in the deploy dir `decoders/` (section 6 uploads it when present); if `archives.json` shows `decoder.name` empty for W3, first check `ls /var/ossec/etc/decoders/shadowmatrix_decoders.xml` on the manager. Fallback if the custom decoder does not decode the real line: route `category queries` to a `syslog daemon` channel, read journald/syslog in the agent, and set the W3 `parentCondition` to `decoded_as named` or `if_sid 12100` (not 12108, which is 'query cache denied'). Record whichever path calibration proves in `calibration-profile.json`.

### 15.5 auditd events missing (log_format audit, augenrules)

Symptom: reading `/opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key` produces nothing in `archives.json`, or lines arrive with `decoder.name` empty.

```bash
sensor "sudo auditctl -l"                                                      # the -w /opt/shadowmatrix-wazuh-lab/audit/ -p r -k shadowmatrix_read rule must be listed
sensor "sudo auditctl -s | grep -E 'enabled|lost|backlog'"                     # enabled 1, lost 0
sensor "sudo ausearch -k shadowmatrix_read -ts recent | tail -n 20"            # records exist?
sensor "sudo grep -B1 -A3 'audit/audit.log' /var/ossec/etc/ossec.conf"        # <log_format>audit</log_format>, NOT syslog
sensor "ls -la /etc/audit/rules.d/; sudo cat /etc/audit/rules.d/shadowmatrix.rules"
```

- Rules file present but not loaded: on Ubuntu, `auditd` loads `/etc/audit/rules.d/*.rules` via `augenrules --load` at start; a syntax error in any rules file aborts the whole load. Run `sudo augenrules --check; sudo augenrules --load; sudo auditctl -l`. Restarting `auditd` under systemd may be refused (`RefuseManualStop`); use `sudo service auditd restart` or `augenrules --load`.
- `-e 2` (immutable) set by another rules file: rules can no longer be added until reboot. Remove the `-e 2` line during calibration and reboot the sensor.
- Wrong `log_format`: the agent must read `/var/log/audit/audit.log` with `<log_format>audit</log_format>`; with `syslog` the multi-record audit event is not reassembled and `audit.key`/`audit.file.name` never appear.
- Watch on the directory (`-w /opt/shadowmatrix-wazuh-lab/audit/ -p r`) fires for every file inside it, including the control file; this is intentional, the CDB list is what makes the decoy specific. If only the decoy path is watched, control trials never produce telemetry at all and the negative control is weaker; keep the directory watch.
- `cat` on a file you just wrote in the same shell may be served from page cache but still generates an `openat` syscall; the audit rule is on `open`-class syscalls (`-p r`), so it fires. If the family script uses a tool that `mmap`s without `open` semantics, switch to `cat`/`head`.
- Field names: Wazuh's auditd decoder exposes `audit.key`, `audit.file.name` (from `PATH` records), `audit.exe`, `audit.auid`. Confirm in `archives.json`; do not assume.

### 15.6 FIM realtime not firing (inotify limits, directory vs file)

Symptom: modifying `/opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx` produces no rule 550 event within seconds (only on the next scheduled scan), or sensor `ossec.log` shows `Unable to add inotify watch` / `realtime queue full`.

```bash
sensor "sudo grep -B2 -A6 'shadowmatrix-wazuh-lab/fim' /var/ossec/etc/ossec.conf"   # <directories realtime=\"yes\" report_changes=\"yes\" check_all=\"yes\">/opt/shadowmatrix-wazuh-lab/fim</directories>
sensor "sudo grep -iE 'realtime|inotify|syscheck' /var/ossec/logs/ossec.log | tail -n 20"    # expect 'Real time file monitoring engine started' and 'Directory added for real time monitoring'
sensor "cat /proc/sys/fs/inotify/max_user_watches /proc/sys/fs/inotify/max_user_instances"
sensor "sudo /var/ossec/bin/wazuh-control status | grep syscheckd"
```

- `<directories>` points at the **file**, not the directory: realtime (inotify) watches directories. Point it at `/opt/shadowmatrix-wazuh-lab/fim` (the directory) and let the list match the full `file` path.
- Realtime never started: `realtime="yes"` must be an attribute on that `<directories>` element; whole-section `<disabled>yes</disabled>` or a `<frequency>`-only config falls back to periodic scans. Restart `wazuh-agent` after changes. The first realtime event only fires after the initial baseline scan completes; wait for `File integrity monitoring scan ended` in `ossec.log` before calibrating.
- inotify limits exhausted (Docker and journald also consume watches): `sudo sysctl -w fs.inotify.max_user_watches=524288 fs.inotify.max_user_instances=512` and persist in `/etc/sysctl.d/99-shadowmatrix.conf`. Provisioning should set this; verify.
- Editor writes via rename (write temp file, rename over target): appears as delete+add (553/554) rather than modify (550). The family script should modify in place (`printf ... >> file` then restore with `truncate`/`sed -i` is itself a rename; prefer `dd conv=notrunc` or `>>` and `truncate -s`). The contract's parent rules for W4 include 550, 553, 554, so all three are covered, but latency and duplicate counts differ; note which pattern the script uses.
- Modification too small / same content: `check_all` compares hashes; writing identical bytes back is not a change. Ensure the positive interaction changes content and then restores it as a **second** change (both may alert; the scorer collapses to one trial outcome).
- Debounce: syscheck may batch rapid successive changes; the 60 s window covers this, but keep the modify-then-restore steps a few seconds apart.
- Manager side: FIM events arrive pre-decoded (`syscheck_integrity_changed` etc.); the list field is `file`. If the alert shows `syscheck.path` rather than `file`, the profile must say so; that is a calibration finding, not a runtime fix.

### 15.7 General: where is the event stuck?

Walk the pipeline in order and find the first stage with nothing:

1. Raw file on the sensor grows (`tail -f` the relevant log).
2. Agent read it: `sensor "sudo grep -F '<asset>' /var/ossec/logs/ossec.log"` is silent by default; enable `<logcollector.debug>2</logcollector.debug>` in `/var/ossec/etc/local_internal_options.conf` during calibration only.
3. Manager received it: `archives.json` (with `logall_json` on) contains the line.
4. Decoder ran: `decoder.name` non-empty and the asset field present.
5. Parent rule fired: `rule.id` = 550/553/554, or the `audit` group, or the learned `named` rule, or the JSON-decoded event with `shadowmatrix_sensor`.
6. Child rule fired: `rule.id` in 1101xx, `rule.groups` includes `shadowmatrix`.
7. Exported: line survives the window and agent filter in `raw-alerts.jsonl`.
8. Scored: linkage matched (`agent.name`, range, timestamp window, canonical value or `bindingId` in `full_log`/fields).

Whatever stage is empty is where to look. Record the diagnosis in `results/calibration/$CAL_TS/notes.md` (calibration) or in the PROTOCOL Gate F diagnosis field (measured; do not fix and re-score).

---

## 16. Post-fix W2 indexing and two-layer evidence (added 2026-09-11)

See `CONTRACT-AMENDMENT-2026-09-11.md`. The sensor now normalizes the W2
PostgreSQL jsonlog and the benchmark deploys a separate control-receipt
instrumentation ruleset. The measured run must additionally produce indexer
evidence and a manager-vs-indexer reconciliation.

### 16.1 Sensor normalization (already applied by `vagrant provision`)

```bash
sensor "systemctl is-active shadowmatrix-postgres-normalizer"
sensor "sudo tail -n 3 /opt/shadowmatrix-wazuh-lab/logs/postgres-normalized/events.jsonl"
sensor "sudo grep -A3 postgres-normalized /var/ossec/etc/ossec.conf"
# every normalized line must carry postgresql_timestamp and no top-level timestamp
sensor "sudo jq -e 'has(\"timestamp\")' /opt/shadowmatrix-wazuh-lab/logs/postgres-normalized/events.jsonl && echo BAD || echo OK"
```

The original jsonlog is never modified (`/opt/shadowmatrix-wazuh-lab/logs/postgres/postgresql-*.json`).

### 16.2 Deploy the control-receipt instrumentation with the ruleset

Generate (deterministic) and add to the deploy directory before `deploy-ruleset.sh`:

```bash
cd "$BENCH" && python experiment/generate_control_receipts.py
# upload config/benchmark-instrumentation/shadowmatrix-control-receipts -> $DEPLOY/lists/
# upload config/benchmark-instrumentation/shadowmatrix_control_receipts.xml -> $DEPLOY/rules/
```

`deploy-ruleset.sh` installs every `lists/shadowmatrix-*` and `rules/*.xml`, so
the receipt list and rules deploy with the deception policy. Receipt rules
(110200-110249) are instrumentation only and are never scored as deception.

### 16.3 Indexer export and reconciliation (new gates)

After the measured run, before restoring anything:

```bash
# manager: export agent-002 indexed documents for the run window
mgr "sudo SM_INDEXER_CRED=1 python3 /tmp/shadowmatrix-export/export_indexer_alerts.py \
  --trials /tmp/shadowmatrix-export/$RUN_ID/trials.jsonl \
  --credential-tar /home/vagrant/wazuh-install-files.tar \
  --run-id $RUN_ID --out /tmp/shadowmatrix-export/$RUN_ID/indexer-alerts.jsonl \
  --report /tmp/shadowmatrix-export/$RUN_ID/export-indexer-report.json"
# host: reconcile
python experiment/reconcile_indexer.py \
  --trials results/measured/$RUN_ID/trials.jsonl \
  --manager-alerts results/measured/$RUN_ID/raw-alerts.jsonl \
  --indexer-alerts results/measured/$RUN_ID/indexer-alerts.jsonl \
  --manifest inputs/trial-manifest.json \
  --asset-manifest config/cdb/compiled-asset-manifest.json \
  --run-id $RUN_ID \
  --out results/measured/$RUN_ID/reconciliation.json \
  --out-md results/measured/$RUN_ID/reconciliation.md
```

The credential is read from the local Wazuh install tarball and is never
written into `results/`. The exporter fails if any agent-001 document is seen.

### 16.4 Summarize with both layers

```bash
python experiment/summarize.py \
  --scored results/measured/$RUN_ID/scored.json \
  --export-report results/measured/$RUN_ID/export-report.json \
  --environment results/measured/$RUN_ID/environment.json \
  --compile-report config/compile-report.json \
  --deploy-report results/calibration/deploy-report-<UTC> \
  --reconciliation results/measured/$RUN_ID/reconciliation.json \
  --out-json results/measured/$RUN_ID/summary.json \
  --out-md results/measured/$RUN_ID/summary.md
```

`summary.md` now reports the manager-rule layer, the control-receipt layer and
the indexer/dashboard layer separately; the end-to-end criterion passes only if
all three pass.
