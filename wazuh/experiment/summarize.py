#!/usr/bin/env python3
"""ShadowMatrix Planner-to-Wazuh benchmark: summary generator.

Produces summary.json and summary.md from scored.json (score_trials.py),
export-report.json (export_alerts.py), environment.json
(record_environment.sh) and, when present, compile-report.json (adapter) and
the deploy report of config/manager/deploy-ruleset.sh. The deploy script
writes a directory ``deploy-report-<UTC>/`` containing ``timing.txt``
(``deploySeconds=`` / ``restartSeconds=`` lines) and ``logtest-results.tsv``;
``--deploy-report`` accepts that directory, the ``timing.txt`` file itself, or
a JSON file with a recognised duration key.

Any input path given explicitly on the command line MUST exist; a missing
file is an error (a mistyped path must not silently degrade the summary).
Only omitted arguments are reported as "absent".

Python 3.12 standard library only.

Reported (design section 12): completed/failed trials; telemetry delivery
rate; TP/TN/FP/FN per family and overall; precision and recall (null when the
denominator is zero) with the small-sample statement; duplicate alerts per
trial; first-alert latency min/median/IQR/max per family; plan compile time
and CDB/rule deployment time separately; configuration/ingestion failures;
and the predeclared success criterion (design section 13) computed strictly
as: every positive trial is TP AND zero control trials are FP.

Wording rule: this is a functional systems-integration result. The summary
never describes feasibility as effectiveness. The claim-boundary paragraph
from the design (section 1) is included verbatim.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

# Verbatim from WAZUH_PLANNER_EXPERIMENT_DESIGN.md section 1, second paragraph.
CLAIM_BOUNDARY = (
    "The experiment is a functional systems-integration evaluation. It can establish that selected planner "
    "assets can be translated into Wazuh monitoring policy and that controlled interactions generate the "
    "intended Wazuh alerts. It cannot establish real-adversary effectiveness, production false-positive rates, "
    "enterprise scalability, production-cloud equivalence, or the validity of all 42 techniques."
)

SMALL_SAMPLE_STATEMENT = (
    "Precision and recall are descriptive statistics of a small, deliberately balanced functional trial "
    "(10 positive and 10 control interactions per family). Trials are seeded, scripted interactions in one "
    "lab, not independent samples of real-world activity, so no confidence intervals are reported and the "
    "values must not be read as estimates of production detection performance or false-positive rates."
)

# Keys searched (in order) in compile-report.json / the deploy report for a
# duration. ``compileWallClockSeconds`` is the key the adapter actually writes
# (adapter/compile_plan_to_wazuh.py, config/compile-report.json);
# ``deploySeconds`` / ``restartSeconds`` are the keys deploy-ruleset.sh writes
# to timing.txt. If none of these keys is present the value is reported as
# null with a note.
DURATION_KEYS_MS = ("compileDurationMs", "durationMs", "elapsedMs", "deployDurationMs", "totalDurationMs")
DURATION_KEYS_S = ("compileWallClockSeconds", "compileDurationSeconds", "deploySeconds", "deployDurationSeconds",
                   "durationSeconds", "elapsedSeconds", "compileTimeSeconds", "deployTimeSeconds")
RESTART_KEYS_S = ("restartSeconds", "restartDurationSeconds")
DEPLOY_TIMING_FILE = "timing.txt"
DEPLOY_LOGTEST_FILE = "logtest-results.tsv"
DEPLOY_JSON_FILE = "deploy-report.json"


def load_json(path: str | None) -> dict | None:
    """Load a JSON file given on the command line. ``None`` only when the
    argument was omitted; an explicitly given path that does not exist is an
    error so a mistyped path cannot silently degrade the summary."""
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"input file given on the command line does not exist: {path}")
    with p.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def parse_timing_txt(path: Path) -> dict:
    """Parse deploy-ruleset.sh ``timing.txt`` (``key=value`` lines, seconds) into a dict of floats."""
    out: dict = {"source": str(path)}
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or "=" not in line or line.startswith("#"):
                continue
            k, _, v = line.partition("=")
            try:
                out[k.strip()] = float(v.strip())
            except ValueError:
                continue
    return out


def parse_logtest_tsv(path: Path) -> dict:
    """Summarise deploy-ruleset.sh ``logtest-results.tsv`` (sid, expected, forbidden, fired, verdict)."""
    verdicts: list[str] = []
    failed: list[str] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            verdicts.append(parts[4])
            if parts[4].upper().startswith("FAIL"):
                failed.append(parts[0])
    return {"logtestSamples": len(verdicts), "logtestFailedSamples": failed,
            "logtestPassed": (len(verdicts) > 0 and not failed)}


def load_deploy_report(path: str | None) -> dict | None:
    """Load the deploy report produced by config/manager/deploy-ruleset.sh.

    Accepts: the ``deploy-report-<UTC>/`` directory (reads ``timing.txt`` and
    ``logtest-results.tsv``, or ``deploy-report.json`` if present), the
    ``timing.txt`` file itself, or a JSON file. ``None`` only when omitted.
    """
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"deploy report given on the command line does not exist: {path}")
    if p.is_dir():
        if (p / DEPLOY_JSON_FILE).exists():
            report = load_json(str(p / DEPLOY_JSON_FILE)) or {}
        elif (p / DEPLOY_TIMING_FILE).exists():
            report = parse_timing_txt(p / DEPLOY_TIMING_FILE)
        else:
            raise SystemExit(f"deploy report directory has neither {DEPLOY_TIMING_FILE} nor {DEPLOY_JSON_FILE}: {path}")
        if (p / DEPLOY_LOGTEST_FILE).exists():
            report.update(parse_logtest_tsv(p / DEPLOY_LOGTEST_FILE))
        report.setdefault("source", str(p))
        return report
    if p.suffix.lower() == ".json":
        return load_json(str(p))
    report = parse_timing_txt(p)
    tsv = p.parent / DEPLOY_LOGTEST_FILE
    if tsv.exists():
        report.update(parse_logtest_tsv(tsv))
    return report


def find_restart_ms(report: dict | None) -> float | None:
    if not isinstance(report, dict):
        return None
    for k in RESTART_KEYS_S:
        if isinstance(report.get(k), (int, float)):
            return float(report[k]) * 1000.0
    return None


def find_duration_ms(report: dict | None) -> tuple[float | None, str | None]:
    if not isinstance(report, dict):
        return None, None
    def search(obj, depth=0):
        if depth > 3 or not isinstance(obj, dict):
            return None, None
        for k in DURATION_KEYS_MS:
            if isinstance(obj.get(k), (int, float)):
                return float(obj[k]), k
        for k in DURATION_KEYS_S:
            if isinstance(obj.get(k), (int, float)):
                return float(obj[k]) * 1000.0, k
        for k, v in obj.items():
            if isinstance(v, dict) and k in ("timing", "timings", "duration", "summary"):
                r = search(v, depth + 1)
                if r[0] is not None:
                    return r
        return None, None
    return search(report)


def ratio(num: int, den: int) -> float | None:
    return (num / den) if den else None


def latency_stats(values: list[int]) -> dict:
    if not values:
        return {"n": 0, "minMs": None, "medianMs": None, "q1Ms": None, "q3Ms": None, "iqrMs": None, "maxMs": None}
    vals = sorted(values)
    if len(vals) >= 2:
        q1, _, q3 = statistics.quantiles(vals, n=4, method="inclusive")
    else:
        q1 = q3 = float(vals[0])
    return {
        "n": len(vals),
        "minMs": vals[0],
        "medianMs": statistics.median(vals),
        "q1Ms": q1,
        "q3Ms": q3,
        "iqrMs": q3 - q1,
        "maxMs": vals[-1],
    }


def collect_failures(scored: dict, export_report: dict | None, deploy_report: dict | None, environment: dict | None) -> list[dict]:
    failures: list[dict] = []
    for t in scored.get("trials", []) + scored.get("warmupTrials", []):
        if t.get("exitStatus") not in (0, None):
            failures.append({"kind": "interaction", "trialId": t["trialId"], "exitStatus": t["exitStatus"]})
    inputs = scored.get("inputs", {})
    for name in ("trials", "alerts"):
        pe = inputs.get(name, {}).get("parseErrors", 0)
        if pe:
            failures.append({"kind": "ingestion", "detail": f"{pe} unparseable lines in {name}"})
    if scored.get("canonicalMismatches"):
        failures.append({"kind": "configuration", "detail": f"{len(scored['canonicalMismatches'])} canonicalization mismatches between compiled asset manifest and scorer"})
    if export_report:
        counts = export_report.get("counts", {})
        for key in ("parseErrors", "missingTimestamp", "badTimestamp"):
            if counts.get(key):
                failures.append({"kind": "ingestion", "detail": f"export {key}={counts[key]}"})
    if isinstance(deploy_report, dict):
        for key in ("errors", "failures"):
            v = deploy_report.get(key)
            if isinstance(v, list) and v:
                failures.append({"kind": "configuration", "detail": f"deploy-report {key}: {v}"})
        for key in ("ok", "success", "validationPassed", "logtestPassed"):
            if deploy_report.get(key) is False:
                failures.append({"kind": "configuration", "detail": f"deploy-report {key}=false"})
        if deploy_report.get("logtestFailedSamples"):
            failures.append({"kind": "configuration", "detail": f"deploy-report logtest failed samples: {deploy_report['logtestFailedSamples']}"})
    if isinstance(environment, dict):
        for key in ("errors", "failures", "warnings"):
            v = environment.get(key)
            if isinstance(v, list) and v:
                failures.append({"kind": "environment", "detail": f"environment {key}: {v}"})
    return failures


def success_criterion(overall: dict, reconciliation: dict | None = None) -> dict:
    """Two-layer predeclared criterion (CONTRACT amendment 2026-09-11).

    Manager-rule layer: every positive trial produced its linked ShadowMatrix
    alert (FN == 0), no control produced one (FP == 0), and every control has
    independent telemetry-receipt evidence (UNVERIFIED == 0).
    Indexer/dashboard layer: the reconciliation report's indexer criterion is
    met (every first linked positive alert indexed with the right rule/agent/
    family/asset, no control deception alert indexed, no missing/duplicate/
    unexpected documents).

    The end-to-end claim passes only when both layers pass.
    """
    positives = overall.get("positives", 0)
    controls = overall.get("controls", 0)
    manager_met = (positives > 0 and overall.get("FN", 0) == 0 and overall.get("TP", 0) == positives
                   and overall.get("FP", 0) == 0 and overall.get("UNVERIFIED", 0) == 0)
    receipts = overall.get("controlReceipts", 0)
    receipt_met = controls > 0 and receipts == controls
    indexer_met = None
    if reconciliation is not None:
        indexer_met = bool((reconciliation.get("indexerCriterion") or {}).get("met"))
    met = bool(manager_met and receipt_met and indexer_met is True)
    return {
        "definition": ("manager-rule layer: all positive trials TP (FN == 0), zero control FP, "
                       "every control has receipt evidence (UNVERIFIED == 0); indexer/dashboard layer: "
                       "every first linked positive alert indexed with the correct rule/agent/family/asset "
                       "and no indexed control deception alert; both layers required"),
        "positives": positives,
        "TP": overall.get("TP", 0),
        "FN": overall.get("FN", 0),
        "FP": overall.get("FP", 0),
        "UNVERIFIED": overall.get("UNVERIFIED", 0),
        "controls": controls,
        "controlReceipts": receipts,
        "managerCriterionMet": bool(manager_met),
        "receiptCriterionMet": bool(receipt_met),
        "indexerCriterionMet": indexer_met,
        "indexerLayerEvaluated": reconciliation is not None,
        "met": met,
    }


def build_summary(scored: dict, export_report: dict | None, environment: dict | None,
                  compile_report: dict | None, deploy_report: dict | None,
                  reconciliation: dict | None = None) -> dict:
    overall = scored.get("overall", {})
    per_family = scored.get("perFamily", {})
    trials = scored.get("trials", [])

    def metrics(c: dict) -> dict:
        return {
            "trials": c.get("trials", 0), "completed": c.get("completed", 0), "failed": c.get("failed", 0),
            "TP": c.get("TP", 0), "TN": c.get("TN", 0), "FP": c.get("FP", 0), "FN": c.get("FN", 0),
            "UNVERIFIED": c.get("UNVERIFIED", 0),
            "precision": ratio(c.get("TP", 0), c.get("TP", 0) + c.get("FP", 0)),
            "recall": ratio(c.get("TP", 0), c.get("TP", 0) + c.get("FN", 0)),
            "interactionCompletionRate": c.get("interactionCompletionRate"),
            "telemetryReceiptRate": c.get("telemetryReceiptRate"),
            "deceptionAlertRate": c.get("deceptionAlertRate"),
            "controlReceipts": c.get("controlReceipts", 0),
            "controlDeceptionAlerts": c.get("controlDeceptionAlerts", 0),
            "duplicateAlertsTotal": c.get("duplicateAlertsTotal", 0),
            "duplicateAlertsPerTrialMean": ratio(c.get("duplicateAlertsTotal", 0), c.get("trials", 0)),
        }

    fam_summary = {}
    for fam, c in per_family.items():
        rows = [t for t in trials if t["family"] == fam]
        fam_summary[fam] = {
            **metrics(c),
            "latency": latency_stats([t["firstAlertLatencyMs"] for t in rows if t.get("firstAlertLatencyMs") is not None]),
            "latencyLinkedTrialOutcomes": sorted({t["outcome"] for t in rows if t.get("firstAlertLatencyMs") is not None}),
            "duplicatesPerTrial": {t["trialId"]: t["duplicateAlertCount"] for t in rows if t["duplicateAlertCount"]},
        }

    compile_ms, compile_key = find_duration_ms(compile_report)
    deploy_ms, deploy_key = find_duration_ms(deploy_report)
    failures = collect_failures(scored, export_report, deploy_report, environment)
    criterion = success_criterion(overall, reconciliation)

    return {
        "tool": "summarize.py",
        "generatedAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "runId": scored.get("runId"),
        "claimBoundary": CLAIM_BOUNDARY,
        "resultType": "functional systems-integration evaluation; feasibility only, not effectiveness",
        "inputs": scored.get("inputs"),
        "warmupTrials": len(scored.get("warmupTrials", [])),
        "overall": {**metrics(overall),
                    "latency": latency_stats([t["firstAlertLatencyMs"] for t in trials if t.get("firstAlertLatencyMs") is not None])},
        "perFamily": fam_summary,
        "smallSampleStatement": SMALL_SAMPLE_STATEMENT,
        "timing": {
            "planCompileMs": compile_ms, "planCompileSource": compile_key,
            "rulesetDeployMs": deploy_ms, "rulesetDeploySource": deploy_key,
            "managerRestartMs": find_restart_ms(deploy_report),
            "deployReportSource": deploy_report.get("source") if isinstance(deploy_report, dict) else None,
            "note": "compile (adapter compile-report.json) and deployment (deploy-ruleset.sh timing) times are reported separately; managerRestartMs is the wazuh-manager restart portion of the deployment; null means the corresponding report was omitted or carried no recognised duration key",
        },
        "export": None if not export_report else {
            "counts": export_report.get("counts"), "filter": export_report.get("filter"),
            "outputSha256": export_report.get("outputSha256"), "indexerCheck": export_report.get("indexerCheck"),
        },
        "reconciliation": None if not reconciliation else {
            "indexerCriterion": reconciliation.get("indexerCriterion"),
            "countsPerRuleId": reconciliation.get("countsPerRuleId"),
            "perFamilyPositiveLinkage": reconciliation.get("perFamilyPositiveLinkage"),
            "missingManagerAlertsInIndexer": len(reconciliation.get("missingManagerAlertsInIndexer", [])),
            "unexpectedIndexerDocuments": len(reconciliation.get("unexpectedIndexerDocuments", [])),
            "duplicateIndexerDocuments": len(reconciliation.get("duplicateIndexerDocuments", [])),
            "positiveLinkageProblems": len(reconciliation.get("positiveLinkageProblems", [])),
            "indexedControlDeceptionAlerts": len(reconciliation.get("indexedControlDeceptionAlerts", [])),
        },
        "alertsIgnoredByScorerCyberwarrior": scored.get("alertsIgnoredCyberwarrior"),
        "unattributedShadowmatrixAlerts": len(scored.get("unattributedShadowmatrixAlerts", [])),
        "unattributedReceiptAlerts": len(scored.get("unattributedReceiptAlerts", [])),
        "failures": failures,
        "environmentRecorded": environment is not None,
        "predeclaredSuccessCriterion": criterion,
    }


def fmt(v, digits=3):
    if v is None:
        return "null (undefined)"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def render_md(s: dict) -> str:
    L: list[str] = []
    crit = s["predeclaredSuccessCriterion"]
    o = s["overall"]
    L.append(f"# ShadowMatrix Planner-to-Wazuh benchmark summary: run `{s['runId']}`")
    L.append("")
    L.append(f"**Predeclared success criterion met: {'yes' if crit['met'] else 'no'}** "
             f"(manager-rule layer: {'met' if crit['managerCriterionMet'] else 'NOT met'}, "
             f"control-receipt layer: {'met' if crit['receiptCriterionMet'] else 'NOT met'}, "
             f"indexer/dashboard layer: "
             f"{'met' if crit['indexerCriterionMet'] else ('NOT evaluated' if crit['indexerCriterionMet'] is None else 'NOT met')}).")
    L.append("")
    L.append(f"Positives={crit['positives']}, TP={crit['TP']}, FN={crit['FN']}, FP={crit['FP']}, "
             f"UNVERIFIED controls={crit['UNVERIFIED']}, control receipts={crit['controlReceipts']}/{crit['controls']}.")
    L.append("")
    L.append("## Claim boundary")
    L.append("")
    L.append(s["claimBoundary"])
    L.append("")
    L.append("This run is a functional systems-integration evaluation. A met criterion shows that the pipeline "
             "worked for these scripted interactions in this lab; it is not evidence of deception effectiveness "
             "against real adversaries.")
    L.append("")
    L.append("## Trials")
    L.append("")
    L.append(f"- Measured trials: {o['trials']} (completed {o['completed']}, failed {o['failed']}); warm-up trials: {s['warmupTrials']} (excluded from counts)")
    L.append(f"- Source interaction completion rate: {fmt(o['interactionCompletionRate'])}")
    L.append(f"- Wazuh telemetry receipt rate (all measured trials): {fmt(o['telemetryReceiptRate'])}")
    L.append(f"- Correct ShadowMatrix deception-alert rate (positives): {fmt(o['deceptionAlertRate'])}")
    L.append(f"- Control trials with independent receipt evidence: {o['controlReceipts']} (UNVERIFIED controls: {o['UNVERIFIED']})")
    L.append("")
    L.append("## Outcomes")
    L.append("")
    L.append("| Scope | Trials | TP | TN | FP | FN | UNVERIFIED | Precision | Recall | Interaction completion | Telemetry receipt | Deception-alert rate | Duplicate alerts (total / mean per trial) |")
    L.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for fam, m in s["perFamily"].items():
        L.append(f"| {fam} | {m['trials']} | {m['TP']} | {m['TN']} | {m['FP']} | {m['FN']} | {m['UNVERIFIED']} | {fmt(m['precision'])} | {fmt(m['recall'])} | {fmt(m['interactionCompletionRate'])} | {fmt(m['telemetryReceiptRate'])} | {fmt(m['deceptionAlertRate'])} | {m['duplicateAlertsTotal']} / {fmt(m['duplicateAlertsPerTrialMean'])} |")
    L.append(f"| Overall | {o['trials']} | {o['TP']} | {o['TN']} | {o['FP']} | {o['FN']} | {o['UNVERIFIED']} | {fmt(o['precision'])} | {fmt(o['recall'])} | {fmt(o['interactionCompletionRate'])} | {fmt(o['telemetryReceiptRate'])} | {fmt(o['deceptionAlertRate'])} | {o['duplicateAlertsTotal']} / {fmt(o['duplicateAlertsPerTrialMean'])} |")
    L.append("")
    L.append(s["smallSampleStatement"])
    L.append("")
    L.append("## Interaction-to-alert latency (first linked alert minus trial start, ms)")
    L.append("")
    L.append("| Family | n | min | median | Q1 | Q3 | IQR | max |")
    L.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for fam, m in s["perFamily"].items():
        lt = m["latency"]
        L.append(f"| {fam} | {lt['n']} | {fmt(lt['minMs'],0)} | {fmt(lt['medianMs'],1)} | {fmt(lt['q1Ms'],1)} | {fmt(lt['q3Ms'],1)} | {fmt(lt['iqrMs'],1)} | {fmt(lt['maxMs'],0)} |")
    lt = o["latency"]
    L.append(f"| Overall | {lt['n']} | {fmt(lt['minMs'],0)} | {fmt(lt['medianMs'],1)} | {fmt(lt['q1Ms'],1)} | {fmt(lt['q3Ms'],1)} | {fmt(lt['iqrMs'],1)} | {fmt(lt['maxMs'],0)} |")
    L.append("")
    L.append("Latency is computed over trials with a linked alert (TP and, if any, FP).")
    L.append("")
    L.append("## Duplicate alerts per trial")
    L.append("")
    any_dup = False
    for fam, m in s["perFamily"].items():
        for tid, d in m["duplicatesPerTrial"].items():
            any_dup = True
            L.append(f"- {tid}: {d} duplicate alert(s) beyond the first")
    if not any_dup:
        L.append("- none")
    L.append("")
    L.append("## Compile and deployment time")
    L.append("")
    t = s["timing"]
    L.append(f"- Plan compilation: {fmt(t['planCompileMs'],0)} ms" + (f" (from `{t['planCompileSource']}`)" if t["planCompileSource"] else " (compile-report.json absent or no duration key)"))
    L.append(f"- CDB/rule deployment: {fmt(t['rulesetDeployMs'],0)} ms" + (f" (from `{t['rulesetDeploySource']}`)" if t["rulesetDeploySource"] else " (deploy report absent or no duration key)"))
    L.append(f"- of which wazuh-manager restart: {fmt(t.get('managerRestartMs'),0)} ms")
    L.append("")
    L.append("## Alert export")
    L.append("")
    if s["export"]:
        c = s["export"]["counts"] or {}
        f = s["export"]["filter"] or {}
        L.append(f"- Lines scanned {c.get('totalLinesScanned')}, kept {c.get('kept')}, excluded out-of-window {c.get('excludedOutOfWindow')}, excluded `cyberwarrior` {c.get('excludedCyberwarrior')} (in-window {c.get('excludedCyberwarriorInWindow')}), parse errors {c.get('parseErrors')}")
        L.append(f"- Filter window [{f.get('lowerBoundUtc')}, {f.get('upperBoundUtc')}] (pad {f.get('padSeconds')} s); raw-alerts.jsonl sha256 `{s['export']['outputSha256']}`")
        L.append(f"- Indexer cross-check: {s['export'].get('indexerCheck')}")
    else:
        L.append("- export-report.json not provided")
    L.append(f"- Alerts ignored by the scorer as `cyberwarrior`: {s['alertsIgnoredByScorerCyberwarrior']}")
    L.append(f"- ShadowMatrix-group alerts not attributable to any trial: {s['unattributedShadowmatrixAlerts']}")
    L.append(f"- Control-receipt alerts not attributable to any trial: {s.get('unattributedReceiptAlerts')}")
    L.append("")
    L.append("## Indexer / dashboard reconciliation")
    L.append("")
    if s.get("reconciliation"):
        rc = s["reconciliation"]
        ic = rc["indexerCriterion"] or {}
        L.append(f"- Indexer criterion met: {'yes' if ic.get('met') else 'no'}")
        L.append(f"- Families without full indexed positive linkage: {ic.get('familiesWithoutFullIndexedPositiveLinkage')}")
        L.append(f"- Missing manager alerts in indexer: {rc['missingManagerAlertsInIndexer']}; unexpected indexer docs: {rc['unexpectedIndexerDocuments']}; duplicate indexer docs: {rc['duplicateIndexerDocuments']}")
        L.append(f"- Positive linkage problems: {rc['positiveLinkageProblems']}; indexed control deception alerts: {rc['indexedControlDeceptionAlerts']}")
        L.append("")
        L.append("| Family | Positives | Manager-linked | Indexed-linked |")
        L.append("|---|---:|---:|---:|")
        for fam, v in (rc["perFamilyPositiveLinkage"] or {}).items():
            L.append(f"| {fam} | {v['positives']} | {v['managerLinked']} | {v['indexedLinked']} |")
    else:
        L.append("- reconciliation.json not provided: the indexer/dashboard layer was NOT evaluated")
    L.append("")
    L.append("## Configuration and ingestion failures")
    L.append("")
    if s["failures"]:
        for f in s["failures"]:
            L.append(f"- [{f['kind']}] " + ", ".join(f"{k}={v}" for k, v in f.items() if k != "kind"))
    else:
        L.append("- none recorded")
    L.append("")
    L.append(f"- environment.json recorded: {'yes' if s['environmentRecorded'] else 'no'}")
    L.append("")
    L.append(f"predeclared success criterion met: {'yes' if crit['met'] else 'no'}")
    L.append("")
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scored", required=True, help="scored.json from score_trials.py")
    ap.add_argument("--export-report", help="export-report.json from export_alerts.py")
    ap.add_argument("--environment", help="environment.json from record_environment.sh")
    ap.add_argument("--compile-report", help="compile-report.json from the adapter (optional)")
    ap.add_argument("--deploy-report", help="deploy report from deploy-ruleset.sh: the deploy-report-<UTC>/ directory, its timing.txt, or a JSON file (optional)")
    ap.add_argument("--reconciliation", help="reconciliation.json from reconcile_indexer.py (required for the end-to-end criterion)")
    ap.add_argument("--out-json", required=True, help="summary.json")
    ap.add_argument("--out-md", required=True, help="summary.md")
    args = ap.parse_args(argv)

    scored = load_json(args.scored)
    if scored is None:
        raise SystemExit(f"scored.json not found: {args.scored}")
    summary = build_summary(scored, load_json(args.export_report), load_json(args.environment),
                            load_json(args.compile_report), load_deploy_report(args.deploy_report),
                            load_json(args.reconciliation))
    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    with Path(args.out_json).open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    with Path(args.out_md).open("w", encoding="utf-8") as fh:
        fh.write(render_md(summary))
    print(f"predeclared success criterion met: {'yes' if summary['predeclaredSuccessCriterion']['met'] else 'no'} -> {args.out_json}, {args.out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
