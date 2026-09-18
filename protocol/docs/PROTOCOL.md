# Measured Protocol: Operator Checklist

This checklist operationalises sections 10-13 of the approved experiment design (`WAZUH_PLANNER_EXPERIMENT_DESIGN.md`). Identifiers come from `CONTRACT.md`; exact commands are in `docs/RUNBOOK.md`. This document is the record of *who confirmed what, when*. Print it or copy it into `results/measured/<runId>/PROTOCOL-signed.md` and fill every signature field as you go.

**Rules of the protocol**

1. Gates are passed in order. A gate that is not signed blocks every later gate.
2. Calibration outputs live under `results/calibration/<UTC>/`. Measured outputs live under `results/measured/<runId>/`. They are never mixed and never overwrite each other.
3. The alert window (60 s), the rule set, and `adapter/calibration-profile.json` are frozen at Gate C. Nothing observed during or after the measured run may change them. If a defect is found, the run is reported as-is, the fix goes back through calibration, and a **new** `runId` is produced.
4. Failures are reported unchanged. The success criterion is predeclared (Gate F) and is not softened, reinterpreted, or narrowed after the fact.
5. The Windows agent `cyberwarrior` (agent ID 001) is never configured, queried, or targeted. Its alerts are excluded from every dataset and the exclusion count is recorded.
6. All tested services run on the sensor VM `shadowmatrix-linux-sensor` (`192.168.56.24`). Nothing is installed on the manager except the generated ruleset, and nothing is installed on the host.

Fill in: `Operator: __________________  runId: wazuh-____________Z  Date (UTC): ____________`

---

## Gate A: Baseline freeze and recoverable snapshot

Design reference: section 2 and section 8 (snapshot before any manager change); stop conditions in section 17.

| # | Check | Evidence file | Done |
|---:|---|---|---|
| A1 | Fresh read-only baseline of the manager recorded (version, revision, services, agents, `<ruleset>` block, existing custom rules/lists). `results/baseline/` must show `WAZUH_VERSION="v4.14.7"` and `WAZUH_REVISION="rc1"`. | `results/baseline/manager-baseline-readonly.txt` | [ ] |
| A2 | The `rc1` revision is acknowledged as a release-candidate build. It is recorded as `v4.14.7 rc1` everywhere and is **not** described as the final 4.14.7 release. | `environment.json` (later), this sheet | [ ] |
| A3 | Rule IDs 110100-110149 confirmed absent from the installed ruleset (baseline shows no hits). | `results/baseline/manager-baseline-readonly.txt` | [ ] |
| A4 | Host free disk >= 15 GB before starting; stop condition is < 10 GB at any point. Record the figure: ________ GB. | this sheet | [ ] |
| A5 | Manager VM `wazuh-4-14-dev` powered off cleanly (`vagrant halt`), VirtualBox snapshot taken with name `pre-shadowmatrix-wazuh-benchmark-<UTC yyyyMMddTHHmmssZ>`. Record the exact name: `pre-shadowmatrix-wazuh-benchmark-________________Z`. | `VBoxManage snapshot list` output saved to `results/measured/<runId>/` or `results/calibration/<UTC>/` | [ ] |
| A6 | Manager restarted; `/var/ossec/etc` backed up with SHA-256 hashes via `config/manager/backup-manager-config.sh`. Backup path and hash file recorded. | backup tarball + `.sha256` on host | [ ] |
| A7 | Confirmed the snapshot is restorable (VirtualBox shows it as a valid snapshot of the powered-off state). If a fresh recoverable snapshot cannot be created: **STOP** (section 17). | this sheet | [ ] |

`Gate A passed  Signature: __________________  Date/time (UTC): __________________`

---

## Gate B: Sensor provisioned and enrolled

Design reference: section 8.

| # | Check | Evidence file | Done |
|---:|---|---|---|
| B1 | Address-conflict check: `192.168.56.24` did not answer before `vagrant up`. | provisioning log | [ ] |
| B2 | Sensor VM `shadowmatrix-linux-sensor` up from `lab/linux-sensor/Vagrantfile` (box `bento/ubuntu-24.04` `202510.26.0`, 2 vCPU, 3072 MB, host-only adapter `VirtualBox Host-Only Ethernet Adapter #3`). | `vagrant status`, provisioning log | [ ] |
| B3 | `wazuh-agent=4.14.7-1` installed, agent name `shadowmatrix-linux-sensor`, enrolled to `192.168.56.21:1515`, reporting to `:1514`; manager `agent_control -l` shows it **Active**. | `agent_control -l` output | [ ] |
| B4 | Lab root `/opt/shadowmatrix-wazuh-lab/{fim,audit,logs/proxy,logs/postgres,logs/named}` exists; deception and control files present at the exact paths in `CONTRACT.md` section 3. | `ls -la` output | [ ] |
| B5 | LocalStack `localstack/localstack:4.14.0` on `127.0.0.1:4566`; nginx `nginx:1.27-alpine` proxy on `127.0.0.1:18080` writing `/opt/shadowmatrix-wazuh-lab/logs/proxy/access.json`; PostgreSQL `postgres:16-alpine` on `127.0.0.1:15432` with `log_destination=jsonlog`; BIND 9 on port 1053 (`127.0.0.1` and `192.168.56.24`) authoritative for `shadow.test` with query log at `/opt/shadowmatrix-wazuh-lab/logs/named/query.log`; auditd active with key `shadowmatrix_read`. | `ss -ltnp`, `docker ps`, `systemctl status` | [ ] |
| B6 | **No service binds beyond loopback or the host-only interface.** `ss -ltnp` shows no `0.0.0.0` / `*` bind for 4566, 18080, 15432, 1053. If any does: **STOP** (section 17). | `ss -ltnp` output | [ ] |
| B7 | No paid LocalStack feature is used; the W1 path is proxy JSON log -> agent -> CDB match only. | `lab/linux-sensor/containers/localstack-compose.yml` review | [ ] |
| B8 | Both VMs on UTC; `date -u` on host, manager, and sensor within 2 s of each other. Record offsets: manager ____ s, sensor ____ s. | `timedatectl` + `date -u` captures | [ ] |

`Gate B passed  Signature: __________________  Date/time (UTC): __________________`

---

## Gate C: Plan compiled, ruleset deployed, calibration complete

Design reference: sections 6, 9, 10, and acceptance gates in section 13. No measured trial begins until **all five** families pass calibration.

| # | Check | Evidence file | Done |
|---:|---|---|---|
| C1 | `inputs/minimal-plan.json` validates against `schemas/minimal-plan-wazuh-v1.schema.json` (adapter exits 0). Plan ID `wazuh-study-plan-01`, schemaVersion `1.1.0`. `config/compile-report.json` `inputs.plan.sha256` and `config/cdb/compiled-asset-manifest.json` `planSha256` both equal `sha256(inputs/minimal-plan.json)` (the shipped `config/` tree was compiled from this plan, not a fixture; RUNBOOK section 5 check). | `config/compile-report.json` | [ ] |
| C2 | Generated files contain no website code and no catalogue text: the plan carries only `id`, `name`, `phase`, `assets`, `monitoringBindings`. Manual review done. | `inputs/minimal-plan.json` | [ ] |
| C3 | All CDB keys correspond only to the five declared deception assets. Every key in `config/cdb/shadowmatrix-*` appears in `compiled-asset-manifest.json` with the matching `bindingId`. | `config/cdb/compiled-asset-manifest.json` | [ ] |
| C4 | **Control assets are absent from every CDB list.** `grep` for each of the five control values across `config/cdb/` returns nothing. | grep output saved | [ ] |
| C5 | Compilation is deterministic: two consecutive compiles of the same input produce byte-identical CDB and rule files (checksums match). If not: **STOP** (section 17). | two `checksums.sha256` compared | [ ] |
| C6 | Ruleset deployed by `config/manager/deploy-ruleset.sh`: files copied, `<list>` entries added to `<ruleset>`, Wazuh configuration validation passed, `wazuh-manager` restarted (CDB lists load only at analysisd start), `.cdb` compiled files present. | deploy log | [ ] |
| C7 | Calibration, **one temporary event per family** (W1..W5), recorded under `results/calibration/<UTC>/`: raw endpoint record + corresponding `archives.json`/`alerts.json` lines. Decoder, parent rule, and the exact decoded field holding the asset value identified for each family and written to `adapter/calibration-profile.json` (the **only** file calibration may change). | `results/calibration/<UTC>/`, `calibration-profile.json` diff | [ ] |
| C8 | Calibration events traversed the **real** endpoint telemetry path (file -> agent -> manager), not `wazuh-logtest` alone. | `archives.json` lines showing `agent.name == "shadowmatrix-linux-sensor"` | [ ] |
| C9 | Plan recompiled and redeployed from the updated profile; `wazuh-logtest` passes for one sample log per family and fires the intended rule in 110100-110149 with groups `shadowmatrix,deception_asset`. | `wazuh-logtest` transcripts in `results/calibration/<UTC>/` | [ ] |
| C10 | W2 label check: the agent `<label key="shadowmatrix_sensor">postgresql_jsonlog</label>` appears as a decoded field usable in `<field>` (design section 5 / CONTRACT section 5). Record what was observed. | calibration alert JSON | [ ] |
| C11 | W3 field check: the BIND query log is decoded by the stock `named` decoders and the qname lands in the expected field (initial guess `url`, decoder `named-query`); parent rule/`if_sid` recorded. | calibration alert JSON | [ ] |
| C12 | **Rollback tested:** `config/manager/rollback-ruleset.sh` restores the pre-change `<ruleset>` and removes generated files; manager restarts clean; then the ruleset is redeployed for the run. | rollback log | [ ] |
| C13 | Calibration events are **not** present in any `results/measured/` directory. | directory listing | [ ] |
| C14 | The alert window is fixed at **60 s** (`alertWindowSeconds: 60` in `inputs/trial-manifest.json`). Any change was made *during* calibration and is documented here: ______________________. After this gate it is frozen. | `inputs/trial-manifest.json` sha256 | [ ] |

`Gate C passed  Signature: __________________  Date/time (UTC): __________________`

---

## Gate D: Pre-run recording and health

Design reference: section 11 steps 1-6.

| # | Check | Evidence file | Done |
|---:|---|---|---|
| D1 | `runId` assigned as `wazuh-<UTC yyyyMMddTHHmmssZ>` and used consistently for the whole run. `results/measured/<runId>/` created and **empty**. | directory | [ ] |
| D2 | Clocks: `date -u` and `timedatectl` recorded on host, manager, and sensor **before** the run; drift <= 2 s. If drift exceeds tolerance: **STOP** (section 17). | `environment.json` | [ ] |
| D3 | Versions recorded per `CONTRACT.md` section 7 (host OS/VirtualBox/Vagrant/git commits; manager Wazuh version+revision, indexer/dashboard, kernel, `df -h`, `free -m`, `ossec.conf` sha256, ruleset hashes; sensor kernel, agent, docker, image digests, bind9, auditd, postgres). | `environment.json` | [ ] |
| D4 | Checksums of `minimal-plan.json`, `trial-manifest.json`, every generated CDB/rule file, `calibration-profile.json`, and the random seed `20260910` recorded. | `environment.json` | [ ] |
| D5 | Plan imported via the adapter and only the documented components restarted (`wazuh-manager`); compile time and deploy time recorded separately. | `compile-report.json`, deploy log | [ ] |
| D6 | All agents Active (`agent_control -l`); indexer and dashboard health green (cluster health / dashboard reachable on 443). `cyberwarrior` is listed but **not touched**. | health output | [ ] |
| D7 | Experimental window marked: `runStart` timestamp recorded. **No** unrelated operational data is deleted from `alerts.json`. If unrelated pre-existing alerts cannot be cleanly filtered by window + `agent.name`: **STOP** (section 17). | `export-report.json` (later) | [ ] |
| D8 | Warm-up: one separately labelled event per family (`trialId` `Wn-WARMUP`, `expectedClass` `warmup`) executed and retained in `trials.jsonl`; excluded from scoring. The runner was started **as root with `/opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh` sourced** (RUNBOOK section 9; supplies `SM_W2_PASSWORD`) and every warm-up record has `exitStatus` 0; a non-zero warm-up aborts the run and a new `runId` is assigned. | `trials.jsonl` | [ ] |

`Gate D passed  Signature: __________________  Date/time (UTC): __________________`

---

## Gate E: Measured run executed

Design reference: section 11 steps 7-9.

| # | Check | Evidence file | Done |
|---:|---|---|---|
| E1 | Trial order derived by `random.Random(20260910)` shuffling, per family, ten `positive` + ten `control` labels; order recorded in `trials.jsonl`. | `trials.jsonl` | [ ] |
| E2 | 100 scored trials executed **one at a time** by `interactions/run_trials.py` on the sensor (as root, `lab-env.sh` sourced, RUNBOOK section 9), each record carrying `runId`, `trialId`, `family`, `expectedClass`, `bindingId`, `assetValue`, `action`, `command`, `startedAtUtc`, `endedAtUtc`, `exitStatus`, `stdoutSha256`, `windowEndUtc`. | `trials.jsonl` (105 lines incl. warm-ups) | [ ] |
| E3 | 60-second window respected after every interaction; no early termination; no manual re-runs of individual trials. Any trial with non-zero `exitStatus` is left in the record and reported as a failed interaction trial. | `trials.jsonl` | [ ] |
| E4 | No interaction touched anything other than the sensor VM's own services (loopback / `192.168.56.24`). | family scripts, `trials.jsonl` commands | [ ] |
| E5 | Operator did **not** inspect alert outcomes and then alter rules, lists, profile, or window during the run. | attestation | [ ] |
| E6 | Clocks re-recorded **after** the run (`date -u`, `timedatectl`) on host, manager, sensor; drift still <= 2 s. | `environment.json` | [ ] |

`Gate E passed  Signature: __________________  Date/time (UTC): __________________`

---

## Gate F: Export, score, summarise; predeclared success criterion

Design reference: section 11 steps 10-12, sections 12 and 13.

| # | Check | Evidence file | Done |
|---:|---|---|---|
| F1 | `experiment/export_alerts.py` run **on the manager**: verbatim lines from `/var/ossec/logs/alerts/alerts.json` with timestamp in `[runStart-5s, lastWindowEnd+5s]`, **excluding** `agent.name == "cyberwarrior"`, otherwise unchanged. | `raw-alerts.jsonl` | [ ] |
| F2 | `export-report.json` written with total scanned, retained, **excluded-cyberwarrior count**, and the exact filter used. Excluded count recorded here: ________. | `export-report.json` | [ ] |
| F3 | Assertion: `grep -c '"name":"cyberwarrior"' raw-alerts.jsonl` returns **0**. | grep output | [ ] |
| F4 | `experiment/score_trials.py` run on the **host**, reading only `trials.jsonl`, `raw-alerts.jsonl`, `inputs/trial-manifest.json`, `config/cdb/compiled-asset-manifest.json`. It imports neither the adapter nor any planner code (verify by reading its imports). | scorer output | [ ] |
| F5 | Linkage applied exactly as predeclared: TP requires an alert with `rule.groups` containing `shadowmatrix` AND `rule.id` in the family's range AND `agent.name == "shadowmatrix-linux-sensor"` AND timestamp in `[startedAtUtc, windowEndUtc]` AND (`full_log` or a decoded field contains the canonical asset value OR the `bindingId`). FP is the same linkage for a control's canonical value. Generic Wazuh alerts on controls are **not** FPs. | scorer output | [ ] |
| F6 | Multiple alerts for one trial collapsed to one trial-level outcome; raw alert count per trial retained (duplicates reported). | `summary.json` | [ ] |
| F7 | `experiment/summarize.py` produced `summary.json` + `summary.md` reporting: completed/failed trials; telemetry delivery rate; TP/TN/FP/FN per family and overall; precision and recall **with the small-sample limitation stated**; duplicate alerts per trial; interaction-to-alert latency min/median/IQR/max; compile time and deploy time separately; configuration/ingestion failures. Accuracy is **not** the only metric. | `summary.json`, `summary.md` | [ ] |

### Predeclared success criterion (do not edit)

> Successful completion of the complete pipeline with every positive trial producing its linked ShadowMatrix-specific alert and no control trial producing such an alert. If the observed result is worse, report it unchanged and diagnose it rather than altering the criterion.

| Observed | Value |
|---|---|
| Positive trials (expected 50) | ______ |
| TP | ______ |
| FN | ______ |
| Control trials (expected 50) | ______ |
| TN | ______ |
| FP | ______ |
| Failed interaction trials (non-zero exit) | ______ |
| Criterion met? (TP = number of positives AND FP = 0 AND no pipeline failure) | YES / NO |

If **NO**: record the diagnosis below, leave every number above unchanged, do not re-score with altered linkage, do not exclude trials after the fact, and do not modify the criterion. A corrected pipeline requires a new calibration cycle (Gate C) and a new `runId`.

Diagnosis (if criterion not met): ____________________________________________________________

`Gate F passed (criterion evaluated and reported unchanged)  Signature: __________________  Date/time (UTC): __________________`

---

## Gate G: Evidence exported and checksummed BEFORE restore

Design reference: section 8 (last paragraph) and section 14.

| # | Check | Evidence file | Done |
|---:|---|---|---|
| G1 | All measured artifacts copied from the VMs to the host under `results/measured/<runId>/`: `raw-alerts.jsonl`, `export-report.json`, `trials.jsonl`, `summary.json`, `summary.md`, `environment.json`, plus the deploy/rollback logs and `wazuh-logtest` transcripts. | directory listing | [ ] |
| G2 | `experiment/record_environment.sh` output merged into `environment.json` (host, manager, sensor, inputs). | `environment.json` | [ ] |
| G3 | `sha256sum` over every file in `results/measured/<runId>/` written to `results/measured/<runId>/checksums.sha256`; top-level `checksums.sha256` regenerated for the repository. | `checksums.sha256` | [ ] |
| G4 | `sha256sum -c checksums.sha256` passes on the host copy. | verification output | [ ] |
| G5 | Screenshots (if any) are stored as supporting illustrations only and are **not** referenced as primary evidence. | file naming | [ ] |
| G6 | README status line updated to reflect the executed phase (for example, `Status: calibration complete; measured run <runId> executed and scored`). | `README.md` | [ ] |

**Only after G4 is signed:**

| # | Check | Done |
|---:|---|---|
| G7 | Sensor destroyed (`vagrant destroy -f`) or snapshotted, as decided. | [ ] |
| G8 | Manager restored to `pre-shadowmatrix-wazuh-benchmark-<UTC>` snapshot (or `rollback-ruleset.sh` run) and verified. | [ ] |
| G9 | If resources permit (design section 11 step 13): repeat Gates B-G from the clean restored state under a new `runId`. | [ ] |

`Gate G passed  Signature: __________________  Date/time (UTC): __________________`

---

## Acceptance-gate cross-reference (design section 13)

The implementation is ready for a measured run only when all of these are true. Each maps to a checklist item above.

| Design section 13 gate | Checklist item |
|---|---|
| Plan validates against the public minimal schema | C1 |
| Generated files contain no website code or full catalogue | C2 |
| All CDB keys correspond only to declared deception assets | C3 |
| Control assets absent from every CDB list | C4 |
| Wazuh configuration validation passes | C6 |
| All rule samples pass `wazuh-logtest` | C9 |
| All agents and the dashboard are healthy | D6 |
| Calibration events traverse real endpoint telemetry paths | C8 |
| Scorer does not use planner implementation code | F4 |
| Clocks, versions, checksums, and random seed recorded | D2, D3, D4, E6 |
| Rollback has been tested | C12 |

## Stop conditions (design section 17)

Pause the measured run and record the reason here if any of the following occurs: a fresh recoverable snapshot cannot be created (A7); evidence cannot be exported before snapshot restore (G1-G4); unrelated alerts cannot be cleanly filtered (D7); free disk < 10 GB (A4); clock drift > 2 s (B8, D2, E6); a service binds beyond the host-only network (B6); paid LocalStack functionality becomes a dependency (B7); the compiler is non-deterministic (C5).

Stop condition triggered? ______  Reason and time (UTC): ____________________________________________
