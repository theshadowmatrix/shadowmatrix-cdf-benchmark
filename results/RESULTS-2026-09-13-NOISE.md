# Benign-traffic (noise) robustness run `noise-20260913T132100Z`

Executed 2026-09-13 13:24:23–13:35:47 UTC against the unchanged ruleset of the accepted measured run `wazuh-20260911T065500Z`. Protocol predeclared in `docs/NOISE_PROTOCOL.md` (copy frozen in the results directory as `NOISE_PROTOCOL.predeclared.md`). Manifest `inputs/noise-manifest.json` (sha256 `6d9bc3f2…d7638`), runner `interactions/run_noise.py`, scorer `experiment/score_noise.py`. Evidence: `results/noise/noise-20260913T132100Z/`.

## Headline

**Predeclared criterion: not met.** 184 executions (92 events × 2 passes). Of the 180 benign executions in classes A–C, 176 produced no deception alert. Four executions produced eight false-positive alerts, all from one mechanism: `ls -la` of the audited directory. All 14 deception alerts in the window are attributed; none is unattributed. The two predeclared class D actions (recursive `chmod -R` over the FIM directory; a checksum job over the audited directory) alerted in 4/4 executions, as expected.

| Scope | Executions | Deception alerts | FP executions | Comment |
|---|---:|---:|---:|---|
| A near-miss | 46 | 4 | 2 | both from A-W5-02 `ls -la` |
| B scanner / enumeration | 86 | 0 | 0 | web path scan, DNS enumeration incl. AXFR/ANY/PTR/version.bind, DB credential probes, TCP sweep |
| C routine administration | 48 | 4 | 2 | both from C-W5-03 `auditctl -l; ls -la` |
| A–C total (benign) | 180 | 8 | 4 | 176/180 silent |
| D asset-touching benign action | 4 | 6 | n/a | alert expected by design: 4/4 |

Per family (classes A–C only):

| Family | Source | Executions | Deception alerts | FP executions | Needle telemetry observed / expected |
|---|---|---:|---:|---:|---:|
| W1 | LocalStack S3 via nginx JSON | 62 | 0 | 0 | 60/60 |
| W2 | PostgreSQL jsonlog | 32 | 0 | 0 | 24/32 (see note 2) |
| W3 | BIND9 query log | 52 | 0 | 0 | 52/52 |
| W4 | Wazuh FIM | 20 | 0 | 0 | 14/16 (see note 3) |
| W5 | Linux auditd | 14 | 8 | 4 | 10/4 (see finding 1) |

Exact-value CDB matching held for every near-miss value tested: sibling and case-variant object keys, bucket listings, database names differing by suffix, case or truncation, a statement whose text contained the decoy database name while connected to another database, hostname variants (plural, subdomain, search-suffix, `-old`, TLD typo), editor backup / previous-year / `.bak` / desktop-copy file names next to the decoy spreadsheet, and every scanner and administrative action that did not touch a decoy value.

## Findings

1. **`ls -l` on the audited directory fires the W5 decoy rule (false positive).** The auditd watch `-w <decoy> -p r` records `lgetxattr` (syscall 192) and `listxattr` (syscall 194), which GNU `ls -l` issues for every entry to render the security context column. Each `ls -la` therefore produced two `audit.file.name = <decoy>` events with key `shadowmatrix_read`, and rule 110140 fired twice. Observed in all four executions (A-W5-02 ×2, C-W5-03 ×2) and, before the run window, in the operator's own inventory command (see `DEVIATIONS.md`). `stat`, `du -sh`, and creating/reading/deleting a sibling `.pub` file produced no audit event and no alert. Mitigation options for a deployment: exclude `comm=ls`/xattr syscalls in the audit rule, or add a Wazuh rule condition on `audit.syscall` (e.g. only `openat`/`read`), at the cost of missing `getfattr`-style probing. This is a sensor-scope finding, not a CDB-matching failure: the value that matched was genuinely the decoy path.
2. **Six PostgreSQL probes without a password never reached authentication.** `psql` aborts client-side (`fe_sendauth: no password supplied`) after the server requests SCRAM, so the server logs only `connection received` without user or database; the benchmark needle (`"user":"admin"` etc.) cannot appear. The two `lab_reader` connections to the maintenance database were refused (`FATAL: permission denied for database "postgres"`); the FATAL record carries `dbname=postgres` and was evaluated by rule 110110 without firing, but the statement needle never executed. In all eight cases family source records were present in the window (2–5 per execution). Wrong-password probes (`scanner`, `sa`, `lab_reader`) were logged with user and database and did not alert.
3. **Wazuh FIM ignores `.swp` files.** The stock agent `<ignore type="sregex">.swp$</ignore>` suppressed every event for `.decoy-payroll-2026.xlsx.swp`; zero syscheck records exist for that path. Consequence for a deception deployment: an editor swap file of a decoy, or a file deliberately named `.swp`, is invisible to FIM.
4. **Class D confirmed as designed.** `chmod -R o-r` / `o+r` over the FIM directory raised two W4 alerts per pass (`changed_attributes: ['permission']`, `rw-r--r-- → rw-r----- → rw-r--r--`). `sha256sum` over the audited directory raised one W5 alert per pass (`openat`, `comm=sha256sum`). These are benign administrative actions that do interact with the decoy; the paper's stance that a decoy interaction is high-suspicion rather than proof of intent applies.
5. **`pg_database_size()` requires CONNECT privilege**: C-W2-03 exited 1 (`permission denied for database postgres`) in both passes; the statement was still logged and evaluated without alert. Recorded as an unexpected command failure; no effect on the criterion.

## Evidence

- `noise-events.jsonl` (184 records), `noise-run-manifest.json`, `run_noise.log`
- `raw-alerts.jsonl` (372 sensor alerts in window; 485 `cyberwarrior` records excluded by the exporter), `export-report.json`
- `raw-archives.jsonl` (1570 archive records in window; 852 `cyberwarrior` excluded), `export-archives-report.json`
- `scored-noise.json`, `scored-noise.md` (causal most-recent-event attribution; every alert lists rule id, timestamp, syscall/comm or FIM changed attributes)
- `environment.json`, `clocks-before.txt`, `clocks-after.txt`, `inputs.sha256`, `installed-ruleset-before.sha256`, `installed-ruleset-after.sha256` (identical), `manager-restore.txt` (archives disabled, hashes rechecked), `restore-baseline.txt`, `restore-check.txt`, `sensor-restore.txt`, `DEVIATIONS.md`, `checksums.sha256`

## Claim boundary

Specificity of exact-value CDB matching against 180 scripted benign executions on one sensor. Not a production false-positive rate: no real workload, no independent adversary, classes authored by the rule authors. The one false-positive mechanism found is a property of the auditd watch configuration, and the two silent gaps (client-side auth abort, FIM `.swp` ignore) are properties of the telemetry sources, not of the plan-to-rule translation.
