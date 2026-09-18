# Benign-traffic (noise) robustness protocol

Predeclared on 2026-09-13 before execution. Companion to `docs/PROTOCOL.md`; identifiers from `CONTRACT.md`. The manifest `inputs/noise-manifest.json` is the authoritative list of events; this file fixes the question, the criterion and the deviations from the accepted measured run `wazuh-20260911T065500Z`.

## 1. Question

Do the five deployed ShadowMatrix deception rules (110100–110140), unchanged from the accepted run, raise a `deception_asset` alert on benign traffic that reaches the same five telemetry sources without carrying the exact decoy asset value?

The accepted run established sensitivity to the planned values (50/50) and non-firing on five authored control values (50/50). It did not exercise near-miss values, scanner traffic or routine administration. This protocol does. It remains a functional laboratory test: scripted, single sensor, no enterprise background workload, no human adversary.

## 2. What is frozen

- Manager ruleset, decoders and CDB lists: byte-identical to the accepted run. Verified by SHA-256 before and after: `shadowmatrix_rules.xml` `f4862077626144d3899d733f21ed695edb5428c9a2b6a9d26abbe91cb104358f`, `shadowmatrix_control_receipts.xml` `96b001172d34bb6f773aebdf928030de19a222354e8a08bf1b6c33ff5c6841c3`, four deception lists as in `config/cdb/`.
- Sensor: same VM, same agent configuration, same lab services and same watched files/directories. No package installed. No audit rule or FIM directory changed.
- Scorer linkage tolerances: 2 s clock skew on the window start, as in the accepted run.

## 3. Deviations from the measured-run protocol (declared)

1. **Archives enabled.** `<logall_json>yes</logall_json>` is set on the manager for the duration of the noise run and reverted afterwards (two manager restarts, no ruleset change). Reason: most benign events match no stock rule and would otherwise leave no trace in `alerts.json`; `archives.json` is the only way to prove that a benign event reached the manager and was evaluated without a deception alert. Archives do not change rule evaluation.
2. **No per-event exclusive window.** Events are spaced 3 s apart with a 30 s attribution window; the criterion is global over the whole run window (Section 5), so overlap cannot hide a false positive.
3. **Sensor access.** The Vagrant SSH key was deleted on 2026-09-11 (security redaction). A new lab-only ed25519 key was added to `vagrant`'s `authorized_keys` for this session and is removed afterwards. No other sensor change.
4. **Non-zero exit is expected for probes.** Connection attempts with wrong credentials, queries for nonexistent names and requests for nonexistent objects fail by design; such events carry `allowNonZeroExit: true`.

## 4. Event classes

| Class | Definition | Predeclared expectation |
|---|---|---|
| A near-miss | Values minimally different from the decoy value in the same source (sibling keys, case and suffix variants, subdomains, editor backup/swap names, statement text that contains the decoy name while connected to another database, metadata-only access) | no deception alert |
| B scanner | Unauthenticated enumeration of the same services: TCP connect sweep, web path scan, DNS name/AXFR/ANY/PTR/version enumeration, database credential probes | no deception alert |
| C routine administration | Legitimate operator actions on the same services: reading and checksumming control files, editing and chmod of control files, inventory queries, zone SOA/NS checks, bucket listings | no deception alert |
| D asset-touching benign action | Recursive `chmod -R` over the monitored FIM directory; an integrity job that checksums every file in the audited directory | deception alert expected (the action does touch the decoy); reported separately, never counted as FP |

Every event is executed twice (two passes). Events whose action cannot generate telemetry in the monitored source (for example `stat` on the decoy key under a read-only file watch, or a TCP connect without a request) are marked `expectedTelemetry: none` and reported as such; their silence is an observation about sensor scope, not a defect.

## 5. Criterion

Met if and only if (a) no class A, B or C execution has a `deception_asset` alert (rule 110100–110149, agent `shadowmatrix-linux-sensor`) in its window containing one of its needles, and (b) no `deception_asset` alert in the exported window is left unattributed to a class D execution. Both counts are reported unchanged. Telemetry proof: for every A–C event with `expectedTelemetry: archive`, at least one `archives.json` record of the family's source contains a needle inside the window; misses are listed.

## 6. Evidence

`results/noise/<runId>/`: `noise-events.jsonl`, `noise-run-manifest.json`, `raw-alerts.jsonl` + `export-report.json`, `raw-archives.jsonl` + `export-archives-report.json` (both via `experiment/export_alerts.py`, `cyberwarrior` excluded and counted), `scored-noise.json`, `scored-noise.md`, `environment.json`, `installed-ruleset.sha256` (before and after), `clocks-before.txt`, `clocks-after.txt`, `restore-check.txt`, `checksums.sha256`.

## 7. Claim boundary

The result speaks to specificity of exact-value CDB matching against the tested benign classes on one sensor. It is not a production false-positive rate: the benign traffic is scripted, the services carry no real workload, and the classes were authored by the same team that wrote the rules.

## Execution

Executed as run `noise-20260913T132100Z` on 2026-09-13; results in `RESULTS-2026-09-13-NOISE.md` and `results/noise/noise-20260913T132100Z/`. The copy `NOISE_PROTOCOL.predeclared.md` in that directory is the version frozen before execution.
