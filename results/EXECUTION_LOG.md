# Execution log (UTC, 2026-09-10/11)

Curated chronological record of what the implementer did, with the file that holds the evidence for each step. The unabridged session transcript is in the Claude Code project directory (see RESULTS-2026-09-11.md section 10).

| Time (UTC) | Action | Evidence |
|---|---|---|
| 19:41 | Read-only baseline of manager (v4.14.7 rc1, no custom rules/lists, IDs 110100-110149 free), host tooling, disk (4 GB free at that point), candidate IP 192.168.56.24 free | `results/baseline/manager-baseline-readonly.txt`, `manager-ruleset-facts-readonly.txt` |
| 19:52 | Wrote CONTRACT.md and plan schema; launched the 13-agent build/review/fix workflow (5 builders, 3 reviewers, 4 fixers, 1 final check) | `CONTRACT.md`, `schemas/`, workflow transcripts `wf_4d4eaa78-541` |
| 19:54 | Backed up `/var/ossec/etc` to host with per-file hashes | `results/baseline/manager-var-ossec-etc-20260910T195419Z.tgz*` |
| 19:55-19:59 | `vagrant halt` (forced after graceful timeout), snapshot `pre-shadowmatrix-wazuh-benchmark-20260910T195635Z`, `vagrant up`; manager unit timed out at boot (pre-existing) and was started manually at 20:02 | `results/baseline/manager-snapshot-log.txt`, `DEVIATIONS.md` |
| 20:36 | Sensor VM created (2 vCPU, 3072 MB) | `results/baseline/sensor-vm-create-log.txt` |
| 20:45-20:58 | Manager staging (path bug fixed), archives enabled for calibration, deploy attempt 1 (stopped at step 5 by pipefail bug), rollback | `results/calibration/deploy-attempt1-*.log`, `rollback-test-attempt1.log` |
| 20:48-21:14 | Sensor provisioning attempts 1-2 failed (duplicate audit localfile), attempt 3 passed self-check; agent 002 enrolled | `results/calibration/sensor-provision-log.txt` |
| 21:09 | Deploy attempt 2 succeeded (4 lists, synthetic logtest samples pass, restart 28.6 s) | `deploy-attempt2-*.log`, `deploy-report-20260910T210917Z/` |
| 21:16-21:23 | Calibration capture: one positive per family; all fired the expected rule | `results/calibration/20260910T211629Z/`, `calibration-run-1.log` |
| 21:24 | Control smoke check: all 10 commands exit 0, 0 ShadowMatrix alerts on control values | `20260910T211629Z/family-smoke-check.txt`, `controls/` |
| 21:26-21:30 | Profile calibrated with real lines; recompiled (CDB bytes unchanged); deploy attempt 3 passed | `adapter/calibration-profile.json`, `deploy-attempt3-calibrated-*.log`, `deploy-report-20260910T212948Z/` |
| 21:31-21:33 | Rollback test to pristine backup (exit 0), archives disabled, final deploy (frozen ruleset, sha `f4862077…`) | `rollback-and-final-deploy-*.log`, `deploy-report-20260910T213208Z/` |
| 21:34-21:36 | Run 1 pre-checks; launched (first launch failed on `--families-dir`, relaunched 21:36:44) | `results/measured/wazuh-20260910T213407Z/` |
| 21:47 | Run 1 ABORTED (manager clock lag, NTP inactive); timesyncd started; scorer tolerance pre-declared | `ABORTED.md`, `DEVIATIONS.md`, `CONTRACT.md` §6 |
| 21:50 | Run 2 launched with synchronised clocks | `results/measured/wazuh-20260910T214950Z/` |
| 22:29 | Sensor guest froze under host memory exhaustion; detected 22:38-22:44 | `INCOMPLETE.md`, VBox.log excerpt in `DEVIATIONS.md` |
| 22:45-22:49 | Sensor hard reset, memory 2048 MB, self-check passed; run 2 partial data salvaged and pipeline dry-run | `sensor-provision-log.txt`, `wazuh-20260910T214950Z/summary.md` (banner) |
| 00:01 | Run 3 pre-checks (clocks within 1 s, NTP offset -908 µs, alerts.json freshly rotated); launched 00:01:50 | `results/measured/wazuh-20260911T000102Z/clocks-before.txt`, `launch.txt` |
| 00:02 | Environment recorded (its sha256 of the decoy file caused one W5 alert; fixed afterwards) | `environment.json`, `DEVIATIONS.md` |
| 01:47 | Run 3 finished: 105 records, 0 failures | `runner.log`, `trials.jsonl` |
| 01:50-01:52 | Post-run: pulled outputs (hashes match), exported 166 verbatim alerts (33 cyberwarrior excluded), scored 50/50/0/0, summarised, screenshots, checksums | `postrun.log`, `export-report.json`, `scored.json`, `summary.md`, `screenshots/`, `checksums.sha256` |
| 01:55 | Independent recount and indexer cross-check (56/100 indexed; W2 rejected by `data.timestamp` date mapping) | `indexer-count-check.txt`, `DEVIATIONS.md` |
| 02:0x | Docs updated, tests re-run (58 + 36 + 19 pass), top-level checksums regenerated, this report written | `RESULTS-2026-09-11.md`, `checksums.sha256` |
