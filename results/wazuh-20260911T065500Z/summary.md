# ShadowMatrix Planner-to-Wazuh benchmark summary: run `wazuh-20260911T065500Z`

**Predeclared success criterion met: yes** (manager-rule layer: met, control-receipt layer: met, indexer/dashboard layer: met).

Positives=50, TP=50, FN=0, FP=0, UNVERIFIED controls=0, control receipts=50/50.

## Claim boundary

The experiment is a functional systems-integration evaluation. It can establish that selected planner assets can be translated into Wazuh monitoring policy and that controlled interactions generate the intended Wazuh alerts. It cannot establish real-adversary effectiveness, production false-positive rates, enterprise scalability, production-cloud equivalence, or the validity of all 42 techniques.

This run is a functional systems-integration evaluation. A met criterion shows that the pipeline worked for these scripted interactions in this lab; it is not evidence of deception effectiveness against real adversaries.

## Trials

- Measured trials: 100 (completed 100, failed 0); warm-up trials: 5 (excluded from counts)
- Source interaction completion rate: 1.000
- Wazuh telemetry receipt rate (all measured trials): 1.000
- Correct ShadowMatrix deception-alert rate (positives): 1.000
- Control trials with independent receipt evidence: 50 (UNVERIFIED controls: 0)

## Outcomes

| Scope | Trials | TP | TN | FP | FN | UNVERIFIED | Precision | Recall | Interaction completion | Telemetry receipt | Deception-alert rate | Duplicate alerts (total / mean per trial) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| W1 | 20 | 10 | 10 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0 / 0.000 |
| W2 | 20 | 10 | 10 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 30 / 1.500 |
| W3 | 20 | 10 | 10 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0 / 0.000 |
| W4 | 20 | 10 | 10 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 10 / 0.500 |
| W5 | 20 | 10 | 10 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0 / 0.000 |
| Overall | 100 | 50 | 50 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 40 / 0.400 |

Precision and recall are descriptive statistics of a small, deliberately balanced functional trial (10 positive and 10 control interactions per family). Trials are seeded, scripted interactions in one lab, not independent samples of real-world activity, so no confidence intervals are reported and the values must not be read as estimates of production detection performance or false-positive rates.

## Interaction-to-first-manager-alert timestamp difference (ms)

| Family | n | min | median | Q1 | Q3 | IQR | max |
|---|---:|---:|---:|---:|---:|---:|---:|
| W1 | 10 | 96 | 910.5 | 316.8 | 1112.2 | 795.5 | 1861 |
| W2 | 10 | 877 | 1291.5 | 968.0 | 1797.2 | 829.2 | 2671 |
| W3 | 10 | 86 | 613.0 | 222.0 | 1359.5 | 1137.5 | 1986 |
| W4 | 10 | 43 | 53.5 | 49.2 | 71.2 | 22.0 | 136 |
| W5 | 10 | 57 | 929.0 | 448.0 | 1416.0 | 968.0 | 1878 |
| Overall | 50 | 43 | 828.5 | 109.0 | 1362.8 | 1253.8 | 2671 |

The difference is computed over trials with a linked alert (TP and, if any,
FP). It does not measure indexer transport, search availability, or dashboard
display latency.

## Duplicate alerts per trial

- W2-001: 3 duplicate alert(s) beyond the first
- W2-002: 3 duplicate alert(s) beyond the first
- W2-003: 3 duplicate alert(s) beyond the first
- W2-004: 3 duplicate alert(s) beyond the first
- W2-006: 3 duplicate alert(s) beyond the first
- W2-008: 3 duplicate alert(s) beyond the first
- W2-009: 3 duplicate alert(s) beyond the first
- W2-013: 3 duplicate alert(s) beyond the first
- W2-015: 3 duplicate alert(s) beyond the first
- W2-019: 3 duplicate alert(s) beyond the first
- W4-002: 1 duplicate alert(s) beyond the first
- W4-004: 1 duplicate alert(s) beyond the first
- W4-007: 1 duplicate alert(s) beyond the first
- W4-009: 1 duplicate alert(s) beyond the first
- W4-011: 1 duplicate alert(s) beyond the first
- W4-012: 1 duplicate alert(s) beyond the first
- W4-013: 1 duplicate alert(s) beyond the first
- W4-014: 1 duplicate alert(s) beyond the first
- W4-015: 1 duplicate alert(s) beyond the first
- W4-020: 1 duplicate alert(s) beyond the first

## Compile and deployment time

- Plan compilation: 61 ms (from `compileWallClockSeconds`)
- CDB/rule deployment: 35800 ms (from `deploySeconds`)
- of which wazuh-manager restart: 19860 ms

## Alert export

- Lines scanned 1694, kept 294, excluded out-of-window 967, excluded `cyberwarrior` 433 (in-window 32), parse errors 0
- Filter window [2026-09-11T06:56:16.528Z, 2026-09-11T08:42:19.221Z] (pad 5 s); manager-side LF output sha256 `fb4ca40cfabf6cbdf7905065fd3cffab0f9b7f8a73a108037357d371f50e066d`; archived CRLF copy sha256 `099d0c7930717c0abd9e942a18d12927cf25439a22369735746e73290a914ac4` (294 parsed JSON records unchanged)
- Indexer cross-check: separate tools: export_indexer_alerts.py + reconcile_indexer.py
- Alerts ignored by the scorer as `cyberwarrior`: 0
- ShadowMatrix-group alerts not attributable to any trial: 0
- Control-receipt alerts not attributable to any trial: 0

## Indexer / dashboard reconciliation

- Indexer criterion met: yes
- Families without full indexed positive linkage: []
- Missing manager alerts in indexer: 0; unexpected indexer docs: 0; duplicate indexer docs: 0
- Positive linkage problems: 0; indexed control deception alerts: 0

| Family | Positives | Manager-linked | Indexed-linked |
|---|---:|---:|---:|
| W1 | 10 | 10 | 10 |
| W2 | 10 | 10 | 10 |
| W3 | 10 | 10 | 10 |
| W4 | 10 | 10 | 10 |
| W5 | 10 | 10 | 10 |

## Configuration and ingestion failures

- none recorded

- environment.json recorded: yes

predeclared success criterion met: yes
