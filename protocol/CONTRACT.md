# ShadowMatrix Planner-to-Wazuh Benchmark: Implementation Contract

This file fixes every shared name, path, port, identifier, and file shape so that independently built parts fit together. It is derived from `../WAZUH_PLANNER_EXPERIMENT_DESIGN.md` (the design is authoritative on method; this file is authoritative on identifiers). Do not change a value here without updating every consumer.

## 0. Non-negotiable constraints (from the owner)

1. Never modify, configure, query, or generate traffic against the Windows agent `cyberwarrior` (agent ID 001). Never include its events in any dataset. Every alert export must filter it out and record how many records were excluded.
2. Snapshot the Wazuh manager VM `wazuh-4-14-dev` (powered off cleanly) as `pre-shadowmatrix-wazuh-benchmark-<UTC yyyyMMddTHHmmssZ>` before any manager change. Also back up `/var/ossec/etc` with SHA-256 hashes.
3. All tested services (LocalStack, logging proxy, PostgreSQL, BIND9, FIM/Auditd targets) run on a NEW Linux VM, never on the manager or the host.
4. Calibration outputs go under `results/calibration/`; measured outputs under `results/measured/<runId>/`. Never mix them.
5. Primary evidence is raw Wazuh alert JSON (`raw-alerts.jsonl`). Screenshots are supporting only.
6. Record versions, SHA-256 checksums, the random seed, and the exact commands executed.
7. Never copy website source, the planner implementation, or the full catalogue into this directory.
8. Acceptance criteria are predeclared in the design (§13). Report failures unchanged.

## 1. Directory layout (host workspace, becomes the public benchmark repository)

```
wazuh-benchmark/
  CONTRACT.md                      this file
  README.md
  LICENSE                          MIT, author-owned code only
  CITATION.cff
  schemas/minimal-plan-wazuh-v1.schema.json
  schemas/trial-manifest-v1.schema.json
  adapter/compile_plan_to_wazuh.py           standalone, Python 3.12 stdlib only
  adapter/calibration-profile.json           decoder/parent-rule/field map, updated ONLY during calibration
  adapter/tests/                             pytest-free unit tests (python -m unittest)
  config/cdb/                                generated CDB lists (adapter output)
  config/rules/shadowmatrix_rules.xml        generated (adapter output)
  config/decoders/shadowmatrix_decoders.xml  hand-written custom decoders (only if calibration proves stock decoders insufficient)
  config/agents/linux-agent.conf             ossec.conf fragments for the sensor agent
  config/manager/deploy-ruleset.sh           copies lists/rules/decoders, edits <ruleset>, validates, restarts analysisd
  config/manager/rollback-ruleset.sh
  config/manager/backup-manager-config.sh
  lab/wazuh-manager/README.md                snapshot + backup procedure (VBoxManage + vagrant ssh)
  lab/wazuh-manager/snapshot-manager.ps1
  lab/linux-sensor/Vagrantfile
  lab/linux-sensor/provision.sh
  lab/linux-sensor/containers/localstack-compose.yml
  lab/linux-sensor/containers/postgresql-compose.yml
  lab/linux-sensor/proxy/nginx.conf
  lab/linux-sensor/dns/named.conf.options, named.conf.local, db.shadow.test
  lab/linux-sensor/auditd/shadowmatrix.rules
  interactions/run_trials.py                 executed ON the sensor VM; writes trials.jsonl
  interactions/families/*.sh                 one positive + one control command per family
  experiment/export_alerts.py                executed ON the manager; filters alerts.json by window + groups
  experiment/score_trials.py                 executed on the host; independent of planner and adapter code
  experiment/summarize.py                    produces summary.json + summary.md
  experiment/record_environment.sh           versions, clocks, checksums
  inputs/minimal-plan.json
  inputs/trial-manifest.json
  results/baseline/                          read-only pre-change inventory (already present)
  results/calibration/<UTC>/
  results/measured/<runId>/{raw-alerts.jsonl,trials.jsonl,summary.json,summary.md,environment.json,checksums.sha256}
  checksums.sha256
```

## 2. Lab identifiers

| Item | Value |
|---|---|
| Manager VM (VirtualBox) | `wazuh-4-14-dev`, guest `wazuh414-dev`, `192.168.56.21`, Vagrant project `<HOST_USER_HOME>\wazuh414-vagrant` |
| Manager Wazuh version | `v4.14.7` revision `rc1` (record; do not call it final) |
| Sensor VM | VirtualBox name `shadowmatrix-linux-sensor`, hostname `shadowmatrix-linux-sensor`, `192.168.56.24`, host-only adapter `VirtualBox Host-Only Ethernet Adapter #3`, box `bento/ubuntu-24.04` (already downloaded, version 202510.26.0), 2 vCPU, 2048 MB RAM (lowered from 3072 MB on 2026-09-10 after a host-memory-induced guest freeze) |
| Sensor Vagrant project | `wazuh-benchmark/lab/linux-sensor/` |
| Wazuh agent on sensor | package `wazuh-agent=4.14.7-1` from `https://packages.wazuh.com/4.x/apt stable main`; agent name `shadowmatrix-linux-sensor`; enrol to `192.168.56.21:1515`, report to `192.168.56.21:1514` |
| Lab root on sensor | `/opt/shadowmatrix-wazuh-lab` |
| FIM directory | `/opt/shadowmatrix-wazuh-lab/fim/` (realtime, report_changes, check_all) |
| Audit directory | `/opt/shadowmatrix-wazuh-lab/audit/` ; audit key `shadowmatrix_read` |
| Service log directory | `/opt/shadowmatrix-wazuh-lab/logs/` (proxy, postgres, named) |
| LocalStack | `localstack/localstack:4.14.0`, bound `127.0.0.1:4566` only |
| Logging proxy | `nginx:1.27-alpine`, bound `127.0.0.1:18080`, JSON access log `/opt/shadowmatrix-wazuh-lab/logs/proxy/access.json` |
| PostgreSQL | `postgres:16-alpine`, bound `127.0.0.1:15432`, `log_destination=jsonlog`, log dir `/opt/shadowmatrix-wazuh-lab/logs/postgres/` , `log_connections=on`, `log_statement=all`, `log_line_prefix` irrelevant for jsonlog |
| DNS | native `bind9` package, `listen-on port 1053 { 127.0.0.1; 192.168.56.24; }`, authoritative for `shadow.test`, query log to `/opt/shadowmatrix-wazuh-lab/logs/named/query.log` |
| Time | both VMs use UTC; record `date -u` and `timedatectl` before/after; tolerance 2 s |

## 3. Event families and fixed asset values

| Family | assetType | Deception asset (in plan, in CDB) | Control asset (in trial manifest ONLY, never in CDB) | Sensor | actions |
|---|---|---|---|---|---|
| W1 | `cloud_resource` | `s3://shadowmatrix-finance-decoy/acquisition-plan.pdf` | `s3://shadowmatrix-public-assets/readme.txt` | `localstack_proxy_json` | `["GetObject"]` |
| W2 | `database_name` | `decoy_finance_ledger` | `control_app_config` | `postgresql_jsonlog` | `["connect","select"]` |
| W3 | `hostname` | `vault-backup.shadow.test` | `intranet-wiki.shadow.test` | `bind9_querylog` | `["query"]` |
| W4 | `file_path` | `/opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx` | `/opt/shadowmatrix-wazuh-lab/fim/control-notes.txt` | `wazuh_fim` | `["modified"]` |
| W5 | `file_path` | `/opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key` | `/opt/shadowmatrix-wazuh-lab/audit/control-readme.txt` | `linux_auditd` | `["read"]` |

Technique IDs used in the minimal plan: W1 -> `SDF-DP06` (Trap Document Seeding), W2 -> `SDF-DP04` (Decoy Service Activation), W3 -> `SDF-LR01` (DNS Record Misdirection), W4 -> `SDF-DP02` (Canary Token Distribution), W5 -> `SDF-DP06`. Only `id`, `name`, `phase`, `assets`, and `monitoringBindings` are included per technique. No descriptions, steps, or catalogue text.

Binding IDs: `bind-w1-s3-001`, `bind-w2-pg-001`, `bind-w3-dns-001`, `bind-w4-fim-001`, `bind-w5-audit-001`. Plan ID `wazuh-study-plan-01`, `schemaVersion` `1.1.0`, `frameworkVersion` `0.1.0`, `environment` `hybrid`, `endpoint` `shadowmatrix-linux-sensor` for all bindings, `alertLevel` 12 for all.

## 4. Canonicalization rules (initial; calibration may revise ONLY via calibration-profile.json)

| assetType | Canonical CDB key | Rationale |
|---|---|---|
| `cloud_resource` (`s3://bucket/key`) | `/bucket/key` (path-style request URI, lowercase bucket, key verbatim, no query string) | nginx logs `$uri` for path-style LocalStack requests; awslocal/aws CLI uses path-style against a custom endpoint |
| `database_name` | verbatim | PostgreSQL jsonlog `dbname` |
| `hostname` | lowercase, no trailing dot | BIND query log prints the qname without trailing dot |
| `file_path` | verbatim absolute path | syscheck `file` and auditd `audit.file.name` |
| `ip_address` | verbatim after `ipaddress` validation | reserved, unused in this study |
| `url` | verbatim | reserved, unused in this study |

CDB list file names (no extension; Wazuh appends `.cdb` when compiling): `shadowmatrix-filepaths`, `shadowmatrix-cloud-resources`, `shadowmatrix-databases`, `shadowmatrix-hostnames`, `shadowmatrix-ips`, `shadowmatrix-urls`. CDB line format `key:value` where value is the bindingId. Lists with zero entries are still emitted (empty file) by the adapter, but `deploy-ruleset.sh` does not install them or add `<list>` entries for them: the Wazuh API rejects zero-byte CDB lists (observed 2026-09-10 on the dashboard) and an empty list can never match. Duplicate canonical keys within one list are a compile error.

## 5. Rule IDs and groups

| Range | Family | Parent condition (initial guess; calibration confirms) |
|---:|---|---|
| 110100-110109 | W1 LocalStack proxy JSON | `<decoded_as>json</decoded_as>` + `<field name="shadowmatrix_sensor">localstack_proxy_json</field>` ; list field `request_path` |
| 110110-110119 | W2 PostgreSQL jsonlog | `<decoded_as>json</decoded_as>` + `<field name="shadowmatrix_sensor">postgresql_jsonlog</field>`; list field `dbname` |
| 110120-110129 | W3 BIND query log | `<if_sid>` of stock named query rule (learn from calibration; expected 12108 or decoder `named`) ; list field learned (expected `url`) |
| 110130-110139 | W4 FIM | `<if_sid>550,553,554</if_sid>`; list field `file` |
| 110140-110149 | W5 Auditd | `<if_group>audit</if_group>` + `<field name="audit.key">shadowmatrix_read</field>`; list field `audit.file.name` |

Every final alert rule: `<group>shadowmatrix,deception_asset,</group>`, level from binding (adapter clamps to 10..14), description `ShadowMatrix deception asset <family>: <field placeholder>` and `<options>no_full_log</options>` is NOT used (keep full_log for evidence). Rule XML is generated by the adapter from `calibration-profile.json`; the adapter never hardcodes field names.

The JSON-sensor sources add a literal field `shadowmatrix_sensor` at log-generation time (nginx `log_format` constant; PostgreSQL cannot add a constant field, so W2 uses the agent `<localfile><label key="shadowmatrix_sensor">postgresql_jsonlog</label>` label instead). Calibration must confirm the label appears as a decoded field usable in `<field>`.

## 6. Trial manifest and records

`inputs/trial-manifest.json`:
```json
{ "manifestVersion": "1.0.0", "planId": "wazuh-study-plan-01", "seed": 20260910,
  "alertWindowSeconds": 60, "trialsPerClassPerFamily": 10,
  "families": [ { "family": "W1", "bindingId": "bind-w1-s3-001", "sensor": "localstack_proxy_json",
      "deception": { "value": "s3://shadowmatrix-finance-decoy/acquisition-plan.pdf", "command": "families/w1.sh positive" },
      "control":   { "value": "s3://shadowmatrix-public-assets/readme.txt",           "command": "families/w1.sh control" } }, ... ] }
```
The runner derives the order with Python `random.Random(seed)` shuffling, per family, a list of 10 `"positive"` + 10 `"control"` labels, and records the derived order in `trials.jsonl`.

`trials.jsonl` record (one per trial):
```json
{"runId":"wazuh-20260910T190000Z","trialId":"W1-007","family":"W1","expectedClass":"positive|control","bindingId":"bind-w1-s3-001","assetValue":"...","action":"GetObject","command":"...","startedAtUtc":"...","endedAtUtc":"...","exitStatus":0,"stdoutSha256":"...","windowEndUtc":"..."}
```
Warm-up trials use `trialId` `Wn-WARMUP` and `expectedClass` `warmup`; they are excluded from scoring but retained.

`raw-alerts.jsonl`: verbatim lines from `/var/ossec/logs/alerts/alerts.json` whose `@timestamp`/`timestamp` falls within `[runStart-5s, lastWindowEnd+5s]`, excluding `agent.name == "cyberwarrior"` (count excluded), unchanged otherwise. The export also writes `export-report.json` with counts and the exact filter.

Scorer linkage for a positive trial to be TP: some alert with `rule.groups` containing `shadowmatrix` AND `rule.id` within the family's range AND `agent.name == "shadowmatrix-linux-sensor"` AND timestamp in `[startedAtUtc - 2 s, windowEndUtc]` (the 2 s is the cross-host clock tolerance of section 2, applied to the window start only because alert timestamps come from the manager and trial timestamps from the sensor; pre-declared 2026-09-10T21:50Z before measured run 2, after run 1 was aborted for manager clock drift) AND (the alert's `full_log` or any decoded field contains the canonical asset value OR the bindingId). Control trial is FP if the same linkage holds for the control's canonical value. The scorer reads only `trials.jsonl`, `raw-alerts.jsonl`, `inputs/trial-manifest.json`, and `config/cdb/compiled-asset-manifest.json` (for canonical values). It must not import the adapter module.

## 7. Versions to record (environment.json)

Host: OS, CPU, RAM, VirtualBox, Vagrant, git commit of `shadowmatrix` working tree (if any) and of `wazuh-benchmark`. Manager: Wazuh version/revision, indexer/dashboard versions, kernel, `df -h`, `free -m`, `ossec.conf` sha256, ruleset file hashes. Sensor: kernel, wazuh-agent version, docker version, image digests, bind9 version, auditd version, postgres version, `date -u` and `timedatectl`. Inputs: sha256 of `minimal-plan.json`, `trial-manifest.json`, every generated CDB/rule file, `calibration-profile.json`.
