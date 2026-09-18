# interactions/ — trial runner and family scripts

Everything in this directory runs **on the Linux sensor VM only**
(`shadowmatrix-linux-sensor`, 192.168.56.24). Nothing here contacts the Wazuh
manager or any Windows host. Identifiers follow `../CONTRACT.md`.

## run_trials.py

```
sudo python3 interactions/run_trials.py \
  --manifest inputs/trial-manifest.json \
  --run-id wazuh-<UTC yyyyMMddTHHmmssZ> \
  --out results/measured/<runId>/trials.jsonl \
  [--families W1,W2,...] [--no-warmup] [--timeout 30] [--dry-run]
```

* Order derivation (CONTRACT §6): per family, `random.Random(f"{seed}-{family}")`
  shuffles `["positive"]*10 + ["control"]*10` in place. The seed string
  (e.g. `20260910-W1`) is recorded in `run-manifest.json`. `--dry-run` prints the
  plan and derived orders as JSON and writes nothing.
* One warm-up trial per family (`Wn-WARMUP`, `expectedClass: warmup`, positive
  command) precedes the 20 measured trials; the scorer reports it separately.
* Each command runs via `subprocess.run` with a 30 s timeout. A timeout is
  recorded as `exitStatus` 124; a spawn failure as 127.
* Timestamps: UTC ISO-8601 with milliseconds and `Z`.
* **Alert window semantics:** `windowEndUtc = endedAtUtc + alertWindowSeconds`
  (60 s from the manifest). The runner sleeps until `windowEndUtc` after every
  trial (warm-up and last trial included) before starting the next one, so
  windows are per trial and never overlap the next interaction. The scorer
  links alerts only inside `[startedAtUtc, windowEndUtc]`.
* `trials.jsonl` records contain exactly the CONTRACT §6 fields. Per-trial
  diagnostics (stderr tail, script JSON, timed-out flag, resolved argv) are in
  `run-manifest.json` next to it, together with seed, derived orders,
  commands, run start/end, `uname`, Python version and the manifest SHA-256.
* The runner refuses to overwrite an existing `trials.jsonl` (use `--force`).
* `--no-sleep` and `--shell` exist for unit tests only; never use them for a
  measured run.

## families/w1.sh … w5.sh

Each takes `positive` or `control`, performs exactly the CONTRACT §3
interaction against the sensor's local services, prints one line of JSON
(`family`, `class`, `action`, `target`, `ok`, …) and exits non-zero on failure.

| Script | Interaction | Positive target | Control target |
|---|---|---|---|
| w1.sh | `curl -sS -o /dev/null -w '%{http_code}'` path-style GET on `http://127.0.0.1:18080/<bucket>/<key>`; both return 200, only CDB membership differs | `s3://shadowmatrix-finance-decoy/acquisition-plan.pdf` | `s3://shadowmatrix-public-assets/readme.txt` |
| w2.sh | `docker exec shadowmatrix-postgres psql -U lab_reader -d <db> -tAc "SELECT count(*) FROM <table>"` | `decoy_finance_ledger` | `control_app_config` |
| w3.sh | `dig @127.0.0.1 -p 1053 +short <name> A` | `vault-backup.shadow.test` | `intranet-wiki.shadow.test` |
| w4.sh | append one line, then restore original bytes from a copy saved outside the FIM directory | `/opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx` | `/opt/shadowmatrix-wazuh-lab/fim/control-notes.txt` |
| w5.sh | `cat <file> > /dev/null` | `/opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key` | `/opt/shadowmatrix-wazuh-lab/audit/control-readme.txt` |

W4 performs **two** modifications per trial (append + restore), so FIM may emit
two `modified` events and therefore two ShadowMatrix alerts per positive trial.
The scorer collapses them into one trial outcome and reports the extra alert
as a duplicate.

Values that only calibration can confirm are environment-overridable and
marked in the scripts: `SM_W2_TABLE` (synthetic table name, default
`synthetic_records` — a guess), `SM_W2_PASSWORD`, `SM_W2_HOST`,
`SM_W4_PAUSE_SECONDS`, plus the service endpoints (`SM_W1_PROXY_URL`,
`SM_W3_SERVER`/`SM_W3_PORT`, `SM_W4_DIR`, `SM_W5_DIR`).

## Downstream pipeline

```
# on the manager (sudo): filter alerts.json to the run window, drop cyberwarrior, verbatim lines
sudo python3 experiment/export_alerts.py --alerts /var/ossec/logs/alerts/alerts.json \
  --trials trials.jsonl --pad-seconds 5 --out raw-alerts.jsonl --report export-report.json

# on the host: independent trial-level scoring (no adapter/planner imports)
python experiment/score_trials.py --trials results/measured/<runId>/trials.jsonl \
  --alerts results/measured/<runId>/raw-alerts.jsonl --manifest inputs/trial-manifest.json \
  --asset-manifest config/cdb/compiled-asset-manifest.json --out results/measured/<runId>/scored.json

python experiment/summarize.py --scored results/measured/<runId>/scored.json \
  --export-report results/measured/<runId>/export-report.json \
  --environment results/measured/<runId>/environment.json \
  --compile-report config/cdb/compile-report.json --deploy-report results/measured/<runId>/deploy-report.json \
  --out-json results/measured/<runId>/summary.json --out-md results/measured/<runId>/summary.md

# tests (host, stdlib unittest)
python -m unittest discover -s wazuh-benchmark/experiment/tests -v
```
