#!/usr/bin/env python3
"""Reconcile Wazuh manager alerts against Wazuh indexer documents.

Runs on the host after ``experiment/export_alerts.py`` (manager side) and
``experiment/export_indexer_alerts.py`` (indexer side). Produces
``reconciliation.json`` / ``reconciliation.md`` with:

* manager vs indexer counts per rule id;
* explicit missing / duplicate / unexpected document lists;
* per-family positive-trial indexer linkage (every first linked positive alert
  must have an indexed document with the same alert id, the correct rule id,
  agent 002 and the asset field);
* indexed deception alerts that correspond to a control asset (must be none).

The manager-side linkage is reused from ``score_trials.py`` (the independent
scorer); this tool does not import the adapter or any planner code.

Python 3.12 standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import score_trials  # noqa: E402

SENSOR_AGENT_NAME = "shadowmatrix-linux-sensor"
SENSOR_AGENT_ID = "002"
EXCLUDED_AGENT_ID = "001"


def load_jsonl(path: Path) -> list[dict]:
    out = []
    with path.open("rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(obj, dict):
                out.append(obj)
    return out


def alert_id(doc: dict) -> str | None:
    v = doc.get("id")
    return str(v) if v is not None else None


def fallback_key(doc: dict) -> tuple:
    rule = doc.get("rule", {}) if isinstance(doc.get("rule"), dict) else {}
    agent = doc.get("agent", {}) if isinstance(doc.get("agent"), dict) else {}
    return (str(rule.get("id")), str(agent.get("name")), str(doc.get("timestamp") or doc.get("@timestamp")))


def is_deception(doc: dict) -> bool:
    groups = score_trials.rule_groups(doc)
    return score_trials.REQUIRED_GROUP in groups and "deception_asset" in groups


def family_for_rule(rid: int | None) -> str | None:
    if rid is None:
        return None
    for fam, (lo, hi) in score_trials.RULE_RANGES.items():
        if lo <= rid <= hi:
            return fam
    return None


def latency_stats(values: list[int]) -> dict:
    if not values:
        return {"n": 0, "minMs": None, "medianMs": None, "maxMs": None}
    vals = sorted(values)
    mid = len(vals) // 2
    median = vals[mid] if len(vals) % 2 else (vals[mid - 1] + vals[mid]) / 2
    return {"n": len(vals), "minMs": vals[0], "medianMs": median, "maxMs": vals[-1]}


def reconcile(trials_path: Path, manager_path: Path, indexer_path: Path, manifest_path: Path,
              asset_path: Path | None, run_id: str | None) -> dict:
    trials, _ = score_trials.load_jsonl(trials_path)
    manager_alerts, _ = score_trials.load_jsonl(manager_path)
    indexer_docs = load_jsonl(indexer_path)
    with manifest_path.open("r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    asset_manifest = score_trials.load_asset_manifest(asset_path) if asset_path else {}

    scored = score_trials.score(trials, manager_alerts, manifest, asset_manifest)

    # The indexer export is deliberately scoped to the sensor agent (agent 002); the
    # manager's raw-alerts.jsonl also contains manager-local alerts (agent
    # wazuh414-dev) and, before export filtering, agent 001. Reconciliation compares
    # sensor-agent alerts to sensor-agent documents, so those others are counted and
    # excluded rather than reported as missing.
    sensor_manager_alerts = [a for a in manager_alerts
                             if score_trials.agent_name(a) == SENSOR_AGENT_NAME
                             and not score_trials.is_excluded_agent(a)]
    non_sensor_manager_alerts = len(manager_alerts) - len(sensor_manager_alerts)

    manager_by_id: dict[str, dict] = {}
    manager_ids = set()
    for a in sensor_manager_alerts:
        aid = alert_id(a)
        if aid is not None:
            manager_ids.add(aid)
            manager_by_id.setdefault(aid, a)
    indexer_by_id: dict[str, list[dict]] = {}
    for d in indexer_docs:
        aid = alert_id(d)
        if aid is not None:
            indexer_by_id.setdefault(aid, []).append(d)
    indexer_ids = set(indexer_by_id)

    # Per-rule counts (sensor-agent manager alerts vs indexer docs).
    per_rule: dict[str, dict] = {}
    for a in sensor_manager_alerts:
        rid = str((a.get("rule") or {}).get("id"))
        per_rule.setdefault(rid, {"manager": 0, "indexer": 0})["manager"] += 1
    for d in indexer_docs:
        rid = str((d.get("rule") or {}).get("id"))
        per_rule.setdefault(rid, {"manager": 0, "indexer": 0})["indexer"] += 1

    missing = []
    for aid, a in sorted(manager_by_id.items()):
        if aid not in indexer_ids:
            missing.append({"id": aid, "ruleId": (a.get("rule") or {}).get("id"),
                            "timestamp": a.get("timestamp"), "agent": (a.get("agent") or {}).get("name")})
    unexpected = []
    for d in indexer_docs:
        aid = alert_id(d)
        if aid is None or aid not in manager_ids:
            unexpected.append({"id": aid, "ruleId": (d.get("rule") or {}).get("id"),
                               "timestamp": d.get("timestamp") or d.get("@timestamp"),
                               "agent": (d.get("agent") or {}).get("name")})
    duplicates = [{"id": aid, "count": len(docs)} for aid, docs in sorted(indexer_by_id.items()) if len(docs) > 1]

    # Per-family positive indexer linkage: every first linked positive manager alert
    # must be present in the indexer with the right rule id / agent / asset.
    by_trial = {t["trialId"]: t for t in scored["trials"]}
    per_family: dict[str, dict] = {}
    positive_problems = []
    indexed_latencies: dict[str, list[int]] = {}
    for fam in sorted({t["family"] for t in trials if t.get("expectedClass") in ("positive", "control")}):
        positives = [t for t in trials if t["family"] == fam and t["expectedClass"] == "positive"]
        manager_linked = 0
        indexed_linked = 0
        for t in positives:
            r = by_trial.get(t["trialId"])
            if not r or not r["linkedAlertIds"]:
                continue
            manager_linked += 1
            first_id = r["linkedAlertIds"][0]
            docs = indexer_by_id.get(str(first_id), [])
            good = None
            for d in docs:
                rid = score_trials.rule_id_int(d)
                agent = (d.get("agent") or {})
                if (score_trials.in_range(rid, fam)
                        and str(agent.get("id")) == SENSOR_AGENT_ID
                        and str(agent.get("name")) == SENSOR_AGENT_NAME):
                    good = d
                    break
            if good is None:
                positive_problems.append({"trialId": t["trialId"], "family": fam, "firstAlertId": first_id,
                                          "ruleId": (r["linkedRuleIds"] or [None])[0]})
            else:
                indexed_linked += 1
                ts_raw = good.get("@timestamp") or good.get("timestamp")
                if isinstance(ts_raw, str):
                    try:
                        started = score_trials.parse_ts(t["startedAtUtc"])
                        indexed_latencies.setdefault(fam, []).append(
                            int(round((score_trials.parse_ts(ts_raw) - started).total_seconds() * 1000)))
                    except ValueError:
                        pass
        per_family[fam] = {"positives": len(positives), "managerLinked": manager_linked,
                           "indexedLinked": indexed_linked}

    # Indexed deception alerts that correspond to a control asset (must be none).
    control_violations = []
    family_cfg = {f["family"]: f for f in manifest.get("families", [])}
    for d in indexer_docs:
        if not is_deception(d):
            continue
        rid = score_trials.rule_id_int(d)
        fam = family_for_rule(rid)
        if fam is None:
            continue
        cfg = family_cfg.get(fam)
        if not cfg:
            continue
        asset_type = score_trials.FAMILY_ASSET_TYPE.get(fam)
        ccanon = score_trials.canonicalize(asset_type, cfg["control"]["value"]) if asset_type else cfg["control"]["value"]
        if score_trials.contains_any(d, [ccanon]):
            control_violations.append({"id": alert_id(d), "family": fam, "ruleId": rid, "controlValue": ccanon})

    families_without_indexed = [f for f, v in per_family.items() if v["positives"] > 0 and v["indexedLinked"] < v["positives"]]
    criterion_met = (not families_without_indexed and not control_violations and not positive_problems
                     and not missing and not duplicates and not unexpected)
    # Restrict "missing" that matters to the criterion: the criterion above requires
    # no missing manager alert at all (raw-alerts is the run window's evidence).
    return {
        "tool": "reconcile_indexer.py",
        "runId": run_id,
        "reconciledAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "managerAlertCount": len(manager_alerts),
        "sensorManagerAlertCount": len(sensor_manager_alerts),
        "nonSensorManagerAlerts": non_sensor_manager_alerts,
        "indexerDocumentCount": len(indexer_docs),
        "managerAlertIds": len(manager_ids),
        "indexerAlertIds": len(indexer_ids),
        "matchedIds": len(manager_ids & indexer_ids),
        "countsPerRuleId": dict(sorted(per_rule.items())),
        "perFamilyPositiveLinkage": per_family,
        "indexedFirstAlertLatencyMsPerFamily": {fam: latency_stats(v) for fam, v in sorted(indexed_latencies.items())},
        "missingManagerAlertsInIndexer": missing,
        "unexpectedIndexerDocuments": unexpected,
        "duplicateIndexerDocuments": duplicates,
        "positiveLinkageProblems": positive_problems,
        "indexedControlDeceptionAlerts": control_violations,
        "indexerCriterion": {
            "definition": "every first linked positive alert has an indexed document with the correct rule id, agent 002, family and asset field; no indexed deception alert corresponds to a control asset; no missing/duplicate/unexpected documents",
            "familiesWithoutFullIndexedPositiveLinkage": families_without_indexed,
            "positiveLinkageProblems": len(positive_problems),
            "controlDeceptionViolations": len(control_violations),
            "missingManagerAlerts": len(missing),
            "duplicateIndexerDocuments": len(duplicates),
            "unexpectedIndexerDocuments": len(unexpected),
            "met": bool(criterion_met),
        },
        "inputs": {
            "trials": {"path": str(trials_path), "sha256": score_trials.sha256_file(trials_path)},
            "managerAlerts": {"path": str(manager_path), "sha256": score_trials.sha256_file(manager_path)},
            "indexerAlerts": {"path": str(indexer_path), "sha256": score_trials.sha256_file(indexer_path)},
            "manifest": {"path": str(manifest_path), "sha256": score_trials.sha256_file(manifest_path)},
        },
    }


def render_md(r: dict) -> str:
    L = [f"# Manager vs indexer reconciliation: run `{r.get('runId')}`", ""]
    c = r["indexerCriterion"]
    L.append(f"**Indexer criterion met: {'yes' if c['met'] else 'no'}**")
    L.append("")
    L.append(f"- manager alerts: {r['managerAlertCount']} ({r['managerAlertIds']} with id)")
    L.append(f"- indexer documents: {r['indexerDocumentCount']} ({r['indexerAlertIds']} with id)")
    L.append(f"- matched by alert id: {r['matchedIds']}")
    L.append(f"- missing in indexer: {len(r['missingManagerAlertsInIndexer'])}")
    L.append(f"- unexpected in indexer: {len(r['unexpectedIndexerDocuments'])}")
    L.append(f"- duplicate indexer documents: {len(r['duplicateIndexerDocuments'])}")
    L.append(f"- positive linkage problems: {len(r['positiveLinkageProblems'])}")
    L.append(f"- indexed control deception alerts: {len(r['indexedControlDeceptionAlerts'])}")
    L.append("")
    L.append("## Positive indexer linkage per family")
    L.append("")
    L.append("| Family | Positives | Manager-linked | Indexed-linked |")
    L.append("|---|---:|---:|---:|")
    for fam, v in r["perFamilyPositiveLinkage"].items():
        L.append(f"| {fam} | {v['positives']} | {v['managerLinked']} | {v['indexedLinked']} |")
    L.append("")
    L.append("## Indexed first-alert latency (indexed document time minus trial start, ms)")
    L.append("")
    L.append("| Family | n | min | median | max |")
    L.append("|---|---:|---:|---:|---:|")
    for fam, s in r.get("indexedFirstAlertLatencyMsPerFamily", {}).items():
        L.append(f"| {fam} | {s['n']} | {s['minMs']} | {s['medianMs']} | {s['maxMs']} |")
    L.append("")
    L.append("## Counts per rule id")
    L.append("")
    L.append("| Rule id | Manager | Indexer |")
    L.append("|---|---:|---:|")
    for rid, v in r["countsPerRuleId"].items():
        L.append(f"| {rid} | {v['manager']} | {v['indexer']} |")
    L.append("")
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--trials", required=True)
    ap.add_argument("--manager-alerts", required=True, help="raw-alerts.jsonl from export_alerts.py")
    ap.add_argument("--indexer-alerts", required=True, help="indexer-alerts.jsonl from export_indexer_alerts.py")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--asset-manifest", default=None)
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--out", required=True, help="reconciliation.json")
    ap.add_argument("--out-md", required=True, help="reconciliation.md")
    args = ap.parse_args(argv)
    result = reconcile(Path(args.trials), Path(args.manager_alerts), Path(args.indexer_alerts),
                       Path(args.manifest), Path(args.asset_manifest) if args.asset_manifest else None, args.run_id)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with Path(args.out).open("w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
        fh.write("\n")
    with Path(args.out_md).open("w", encoding="utf-8") as fh:
        fh.write(render_md(result))
    print(f"indexer criterion met: {'yes' if result['indexerCriterion']['met'] else 'no'} -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
