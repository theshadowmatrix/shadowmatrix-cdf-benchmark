# Evidence Boundary

This document states, artifact by artifact, what the material in this repository can and cannot support. It exists so that a reader, reviewer, or co-author can cite the results without overstating them. Where a limitation is inherited from the experiment design it is referenced by section number of `WAZUH_PLANNER_EXPERIMENT_DESIGN.md`.

## 1. The outer boundary

The experiment is a **functional systems-integration evaluation** (design section 1). Everything below sits inside that boundary.

| It can establish | It cannot establish |
|---|---|
| That a versioned planner export, restricted to a minimal schema, can be validated and compiled deterministically into Wazuh CDB lists and generated rules. | Real-adversary effectiveness. No adversary, emulated or real, is involved. |
| That controlled, scripted interactions with five declared deception assets on one Linux sensor generate ShadowMatrix-labelled Wazuh alerts within a 60-second window. | Production false-positive rates. Controls are five hand-picked look-alike assets, not benign production traffic. |
| That equivalent scripted interactions with five undeclared control assets do **not** generate ShadowMatrix-labelled alerts. | Enterprise scalability. One agent, five lists, a handful of entries per list. |
| That the trial-level outcome can be scored independently of the planner and adapter from raw alert JSON. | Production-cloud equivalence. W1 uses LocalStack behind a local nginx proxy, not AWS S3 or CloudTrail. |
| Interaction-to-alert latency on this specific two-VM VirtualBox range. | Validity of all 42 ShadowMatrix techniques. Five technique IDs are referenced; only their asset bindings are exercised. |

## 2. Calibration evidence vs measured evidence

| Artifact | Location | Supports | Does not support |
|---|---|---|---|
| Calibration records (raw endpoint log line, `archives.json`/`alerts.json` lines, `wazuh-logtest` transcripts) | `results/calibration/<UTC>/` | That a given decoder, parent rule, and field name exist in Wazuh `v4.14.7 rc1` for a given log shape; the values written into `adapter/calibration-profile.json`. | Any performance or accuracy figure. Calibration events were generated **to learn** the field mapping and were observed before the rules were finalised. Reporting them as detections would be circular. |
| Measured records | `results/measured/<runId>/` | Every reported TP/TN/FP/FN, precision, recall, duplicate, and latency figure. | Anything outside the run window or from any agent other than `shadowmatrix-linux-sensor`. |

Calibration and measured data are physically separated and must never be merged, re-labelled, or pooled. A measured run whose rules were changed after looking at measured outcomes is invalid and must be re-run under a new `runId` after re-calibration (design sections 10-11; `docs/PROTOCOL.md` Gate C).

## 3. Raw alert JSON vs screenshots

| Artifact | Status | Reason |
|---|---|---|
| `raw-alerts.jsonl` | **Primary evidence.** | Verbatim lines from `/var/ossec/logs/alerts/alerts.json`, filtered only by time window and by exclusion of `agent.name == "cyberwarrior"`. Each line retains `rule.id`, `rule.groups`, `agent.name`, timestamp, decoded fields, and `full_log`, which is exactly what the scorer's linkage test needs. The filter itself is recorded in `export-report.json` together with counts. |
| `trials.jsonl` | **Primary ground truth.** | Written by the runner at execution time, one record per trial, with the seeded order, UTC start/end, expected class, command, and exit status. |
| `summary.json` / `summary.md` | **Derived.** | Fully recomputable from `trials.jsonl`, `raw-alerts.jsonl`, `inputs/trial-manifest.json`, and `config/cdb/compiled-asset-manifest.json` by `experiment/score_trials.py` + `experiment/summarize.py`. If a summary disagrees with a recomputation, the recomputation wins. |
| Dashboard screenshots | **Supporting illustration only.** | A screenshot shows that the dashboard rendered something at some time. It cannot be checksummed against the source, cannot be filtered by trial window, cannot be linked to a `bindingId`, and cannot be re-scored. Screenshots are never cited as evidence of a TP or of the absence of an FP. |
| Indexer/dashboard queries | **Not used as evidence.** | The indexer receives alerts after `alerts.json` is written; the file is the earlier, simpler, and directly checksummed source. |

## 4. Known mechanism limitations that bound the claims

### 4.1 CDB lists are a static membership check with reload-on-restart

Wazuh CDB lists are compiled to `.cdb` files and loaded when `wazuh-analysisd` starts (design section 6). Consequences for interpretation:

- Adding, removing, or changing a deception asset requires redeploying the list **and restarting the manager**. The benchmark therefore demonstrates a *batch* handoff from planner to SIEM, not live synchronisation. Any operational claim must say so (design section 15, Discussion).
- The list performs exact-key membership on one decoded field. It does not perform pattern matching, normalisation, or fuzzy matching. If telemetry represents the asset differently from the canonical key (case, trailing dot, path-style vs virtual-hosted URI), the match fails. Canonicalisation rules in `CONTRACT.md` section 4 are the adapter's compensating step, and their correctness is exactly what calibration confirms; they are not guaranteed to hold for other log sources or Wazuh versions.
- CDB lists do not collect telemetry. If the agent never receives an event with the relevant field (a missed FIM inotify event, a silent BIND query log, an undecoded JSON line), the list is never consulted. A false negative in this benchmark may be a telemetry failure rather than a policy failure; `summary.json` reports telemetry delivery rate separately for this reason.

### 4.2 The manager is a release-candidate build

The manager reports `WAZUH_VERSION="v4.14.7"` and `WAZUH_REVISION="rc1"` (`results/baseline/manager-baseline-readonly.txt`). All results are results **on `rc1`**. They are not represented as results on the final 4.14.7 release (design section 2). Decoder names, stock rule IDs (for example the `named` decoders, rules 550/553/554, the `audit` group), and JSON decoder behaviour could differ in the final build; a reader repeating the experiment on a different revision must re-calibrate and must not assume `adapter/calibration-profile.json` transfers unchanged.

### 4.3 Single-host VirtualBox range

Both VMs share one Windows 11 host, one VirtualBox instance, and one host-only network. Consequences:

- Latency figures (min/median/IQR/max) reflect a lightly loaded local hypervisor with no network path beyond a virtual switch. They say nothing about WAN, multi-site, or loaded-manager latency.
- Clock agreement within 2 s is verified before and after each run, but both guests ultimately derive time from the same host; drift behaviour on independent hardware is not tested.
- Resource contention between the indexer/dashboard and the tested services is avoided by design (services live on the sensor VM), so the range does not exercise the manager under production ingestion load.

### 4.4 Synthetic interactions

Every positive and control interaction is a scripted command in `interactions/families/w1..w5.sh`, executed by the runner on the sensor itself against loopback/host-only services. Consequences:

- The interactions are deterministic and known to the operator in advance. They test whether the *pipeline* works for a defined event shape, not whether an unknown actor's behaviour would be caught.
- The controls are look-alike assets chosen by the authors. They test the CDB's exact-match specificity, not the false-positive behaviour of the rules under realistic benign traffic. A zero-FP result means "these five control values were not in the lists", nothing more.
- Randomisation of trial order reduces ordering effects only; it does not turn 100 scripted trials into independent real-world samples (design section 11). Precision and recall are reported with this small-sample limitation stated and accuracy is never the sole metric (design section 12).
- Ten positive and ten control trials per family is enough to detect gross pipeline failure, not to estimate a rate with a meaningful confidence interval.

### 4.5 Author-derived rules

The rules in `config/rules/shadowmatrix_rules.xml` are generated by the authors' adapter from the authors' calibration profile, and the family scripts were written by the same authors. There is no independent rule author, no red team, and no blind evaluator. What is independent is the **scorer**: `experiment/score_trials.py` imports neither the adapter nor any planner code and applies a linkage rule fixed before the run. This separates *scoring* from *rule authoring*; it does not make the rules themselves independent.

### 4.6 What W4 and W5 do and do not detect

- W4 (Wazuh FIM) detects **modification** of the declared file. Standard FIM evidence is limited to create/modify/delete/attribute changes; W4 makes no read-detection claim (design section 7).
- W5 (auditd, key `shadowmatrix_read`) detects an audited **read** syscall on the declared path as recorded by the kernel audit subsystem, collected via the Wazuh agent. It depends on the audit rule being loaded and on `log_format` producing lines the Wazuh `auditd` decoder accepts.

### 4.7 W1 is LocalStack behind a local proxy, not AWS

W1 exercises an S3-compatible `GetObject` against LocalStack 4.14.0 via an nginx JSON access log. No CloudTrail, no AWS account, no Wazuh AWS module, no paid LocalStack feature is involved (design section 7). The result supports "a path-style S3 request URI can be compiled into a CDB key and matched from a proxy log". It does not support any statement about AWS CloudTrail, S3 server access logging, or Wazuh's AWS integration.

## 5. Excluded data and why its absence is not a gap

- Alerts from agent `cyberwarrior` (ID 001) are excluded by filter and the count of excluded records is in `export-report.json`. That agent is the host computer; it is not part of the range and its events are out of scope by design (design sections 2 and 8). The exclusion is a scope boundary, not a data-cleaning step.
- Unrelated operational alerts outside `[runStart-5s, lastWindowEnd+5s]` are excluded by the time window. Nothing is deleted from the manager (design section 11 step 5).
- Calibration events are excluded from measured results for the reason in section 2 above.

## 6. What a reader may safely say

Permitted, with the qualifiers shown:

- "In a two-VM VirtualBox range running Wazuh 4.14.7 (rc1), the adapter compiled five declared deception assets into CDB lists and rules, and scripted interactions produced/failed to produce ShadowMatrix-specific alerts in N of 50 positive and M of 50 control trials." (Fill N and M from `summary.json`; never round to "all" or "none" unless the numbers are exactly 50 and 0.)
- "Median interaction-to-alert latency on this range was X s (IQR Y-Z s)."
- "The scorer is independent of the planner and adapter code."

Not permitted:

- Any statement about detection effectiveness against adversaries, production false-positive rates, cloud-provider fidelity, or the 42-technique catalogue.
- Describing the build as the final 4.14.7 release.
- Citing screenshots, dashboard views, or indexer counts as evidence of a trial outcome.
- Reporting calibration events as detections, or pooling them with measured trials.
- Reporting a result different from `summary.json` produced by the frozen linkage rule, or a criterion softer than the one predeclared in `docs/PROTOCOL.md` Gate F.

## 7. Status caveat

The README status line records whether calibration and the measured run have actually been executed. Until it says otherwise, this repository contains **implementation and protocol only, and no measured result exists to cite**.


## Clock tolerance in the scorer

Alert timestamps are assigned by the manager and trial timestamps by the sensor. The scorer links an alert to a trial when its timestamp lies in `[startedAtUtc - 2 s, windowEndUtc]`; the 2 s is the cross-host clock tolerance stated in CONTRACT.md section 2 and was pre-declared before measured run 2 (after run 1 was aborted for manager clock drift, see results/baseline/DEVIATIONS.md). Reported first-alert latencies are measured from the real `startedAtUtc` and can be slightly negative when the manager clock lags; they are pipeline latencies at the resolution of two NTP-synchronised clocks, not precise one-way delays.
