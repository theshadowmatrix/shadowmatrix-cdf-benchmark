#!/usr/bin/env python3
"""ShadowMatrix Planner-to-Wazuh benchmark: independent trial-level scorer.

Runs on the host. Reads ONLY: trials.jsonl, raw-alerts.jsonl,
inputs/trial-manifest.json and config/cdb/compiled-asset-manifest.json.
It does NOT import the adapter or any planner code (CONTRACT.md section 6,
design section 13 "the scorer does not use planner implementation code").

Python 3.12 standard library only.

Linkage (CONTRACT section 6): an alert is linked to a trial iff ALL hold:
  1. ``rule.groups`` contains ``shadowmatrix``;
  2. ``rule.id`` is within the trial family's rule-ID range (RULE_RANGES);
  3. ``agent.name == "shadowmatrix-linux-sensor"``;
  4. alert timestamp within ``[startedAtUtc - SKEW_TOLERANCE_SECONDS, windowEndUtc]``
     (inclusive). SKEW_TOLERANCE_SECONDS = 2.0 is the cross-host clock tolerance
     pre-declared in CONTRACT.md section 2: alert timestamps are stamped by the
     manager, trial timestamps by the sensor, and a manager clock that is a few
     hundred milliseconds behind would otherwise place a genuine alert "before"
     the trial started. Pre-declared before measured run 2 on 2026-09-10 after
     run 1 was aborted for exactly this reason (see DEVIATIONS.md); the window
     END is never extended.
  5. the canonical asset value OR (positive / warm-up trials only) the
     bindingId occurs as a substring of ``full_log`` or of ANY string field
     anywhere in the alert (recursive walk). For control trials only the
     control's canonical value is a match needle (CONTRACT section 6).

Outcome per trial: positive+linked -> TP, positive+none -> FN,
control+deception-linked -> FP, control+receipt-but-no-deception -> TN,
control+no-evidence-at-all -> UNVERIFIED. Warm-up trials are scored the same
way for information but reported separately and excluded from all counts.

Three separate rates replace the old ambiguous "telemetry delivery rate"
(handoff section 6):

* interaction completion rate = trials whose command exited 0 / all trials;
* Wazuh telemetry receipt rate = trials with positive evidence that the
  interaction reached Wazuh (a linked deception alert for a positive, or a
  benchmark control-receipt alert for a control) / all trials;
* correct ShadowMatrix deception-alert rate = TP / positives.

Control-receipt alerts are benchmark instrumentation (group
``shadowmatrix_benchmark_control_receipt``); they are never counted as
deception alerts and a control is FP only on a genuine ``deception_asset``
linkage to the control's canonical value.

Alerts from agent ``cyberwarrior`` / id ``001`` are ignored and counted, as a
defence in depth behind the exporter's exclusion.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Rule-ID ranges per family, copied from CONTRACT.md section 5 (inclusive).
# Deliberately hardcoded here so the scorer stays independent of the adapter
# and of calibration-profile.json; if the contract table changes, change this.
RULE_RANGES: dict[str, tuple[int, int]] = {
    "W1": (110100, 110109),  # LocalStack proxy JSON
    "W2": (110110, 110119),  # PostgreSQL jsonlog
    "W3": (110120, 110129),  # BIND query log
    "W4": (110130, 110139),  # FIM
    "W5": (110140, 110149),  # Auditd
}
# Benchmark-only control-receipt instrumentation (experiment/generate_control_receipts.py).
# These rules are NOT the deployable deception policy: they exist only so a control that
# is correctly ignored still leaves manager/indexer evidence. They must never be scored
# as deception alerts.
RECEIPT_RANGES: dict[str, tuple[int, int]] = {
    "W1": (110200, 110209),
    "W2": (110210, 110219),
    "W3": (110220, 110229),
    "W4": (110230, 110239),
    "W5": (110240, 110249),
}
RECEIPT_GROUP = "shadowmatrix_benchmark_control_receipt"
REQUIRED_GROUP = "shadowmatrix"
SKEW_TOLERANCE_SECONDS = 2.0  # CONTRACT section 2 clock tolerance; applied to the window START only

SENSOR_AGENT_NAME = "shadowmatrix-linux-sensor"
EXCLUDED_AGENT_NAME = "cyberwarrior"
EXCLUDED_AGENT_ID = "001"

# assetType per family from CONTRACT section 3; used for canonicalization.
FAMILY_ASSET_TYPE = {
    "W1": "cloud_resource",
    "W2": "database_name",
    "W3": "hostname",
    "W4": "file_path",
    "W5": "file_path",
}


def parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonicalize(asset_type: str, value: str) -> str:
    """CONTRACT section 4 canonicalization, re-implemented independently.

    Used for control assets (which are never in the compiled asset manifest)
    and as a cross-check for deception assets. Calibration may revise the
    adapter's rules via calibration-profile.json; if it does, the compiled
    asset manifest is authoritative for deception values and this function
    must be updated to match for controls (see ``canonicalMismatches`` in the
    output).
    """
    if asset_type == "cloud_resource":
        if not value.startswith("s3://"):
            raise ValueError(f"cloud_resource must be s3://bucket/key: {value!r}")
        rest = value[len("s3://"):].split("?", 1)[0]
        bucket, _, key = rest.partition("/")
        return f"/{bucket.lower()}/{key}"
    if asset_type == "database_name":
        return value
    if asset_type == "hostname":
        return value.lower().rstrip(".")
    if asset_type == "file_path":
        return value
    if asset_type == "ip_address":
        ipaddress.ip_address(value)
        return value
    if asset_type == "url":
        return value
    raise ValueError(f"unknown assetType {asset_type!r}")


def load_jsonl(path: Path) -> tuple[list[dict], int]:
    records: list[dict] = []
    errors = 0
    with path.open("rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                errors += 1
                continue
            if isinstance(obj, dict):
                records.append(obj)
            else:
                errors += 1
    return records, errors


def load_asset_manifest(path: Path | None) -> dict[str, dict]:
    """Return {bindingId: entry}. Tolerates a top-level list or a dict whose
    entries live under one of several plausible keys; each entry must carry a
    bindingId and a canonical value (``canonicalValue`` preferred)."""
    if path is None:
        return {}
    if not path.exists():
        # An explicitly given path that is missing is an error: silently scoring
        # without the compiled canonical values would degrade the result unnoticed.
        raise SystemExit(f"asset manifest given on the command line does not exist: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    entries = None
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        for key in ("entries", "assets", "bindings", "items"):
            if isinstance(data.get(key), list):
                entries = data[key]
                break
        if entries is None and all(isinstance(v, dict) for v in data.values()) and any("canonicalValue" in v for v in data.values()):
            entries = [dict(v, bindingId=v.get("bindingId", k)) for k, v in data.items()]
    if entries is None:
        raise SystemExit(f"unrecognised compiled-asset-manifest shape in {path}")
    out: dict[str, dict] = {}
    for e in entries:
        bid = e.get("bindingId")
        if bid:
            out[bid] = e
    return out


def manifest_canonical(entry: dict) -> str | None:
    for key in ("canonicalValue", "canonical_value", "canonicalKey", "cdbKey", "canonical"):
        v = entry.get(key)
        if isinstance(v, str) and v:
            return v
    return None


def iter_strings(obj):
    """Yield every string anywhere in a nested JSON structure (keys excluded)."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_strings(v)


def contains_any(alert: dict, needles: list[str]) -> bool:
    full_log = alert.get("full_log")
    if isinstance(full_log, str) and any(n in full_log for n in needles):
        return True
    for s in iter_strings(alert):
        if any(n in s for n in needles):
            return True
    return False


def rule_id_int(alert: dict) -> int | None:
    rule = alert.get("rule")
    if not isinstance(rule, dict):
        return None
    try:
        return int(rule.get("id"))
    except (TypeError, ValueError):
        return None


def rule_groups(alert: dict) -> list[str]:
    rule = alert.get("rule")
    if not isinstance(rule, dict):
        return []
    groups = rule.get("groups")
    return [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else []


def agent_name(alert: dict) -> str | None:
    agent = alert.get("agent")
    return agent.get("name") if isinstance(agent, dict) else None


def is_excluded_agent(alert: dict) -> bool:
    agent = alert.get("agent")
    if not isinstance(agent, dict):
        return False
    return agent.get("name") == EXCLUDED_AGENT_NAME or str(agent.get("id", "")) == EXCLUDED_AGENT_ID


def alert_ts(alert: dict) -> datetime | None:
    raw = alert.get("timestamp") or alert.get("@timestamp")
    if not isinstance(raw, str):
        return None
    try:
        return parse_ts(raw)
    except ValueError:
        return None


def in_range(rid: int | None, family: str) -> bool:
    if rid is None or family not in RULE_RANGES:
        return False
    lo, hi = RULE_RANGES[family]
    return lo <= rid <= hi


def in_receipt_range(rid: int | None, family: str) -> bool:
    if rid is None or family not in RECEIPT_RANGES:
        return False
    lo, hi = RECEIPT_RANGES[family]
    return lo <= rid <= hi


def score_trial(trial: dict, alerts: list[tuple[dict, datetime | None, int]], needles: list[str]) -> dict:
    """alerts: list of (alert, parsed_ts, line_index)."""
    family = trial["family"]
    started = parse_ts(trial["startedAtUtc"])
    start = started - timedelta(seconds=SKEW_TOLERANCE_SECONDS)  # tolerance widens the window start only
    end = parse_ts(trial["windowEndUtc"])
    linked: list[tuple[dict, datetime, int]] = []
    receipts: list[tuple[dict, datetime, int]] = []
    family_telemetry = 0
    for alert, ts, idx in alerts:
        if ts is None or not (start <= ts <= end):
            continue
        if agent_name(alert) != SENSOR_AGENT_NAME:
            continue
        rid = rule_id_int(alert)
        if in_range(rid, family):
            family_telemetry += 1
        # Deception linkage: the ShadowMatrix deception rule and group, matching the asset.
        if in_range(rid, family) and REQUIRED_GROUP in rule_groups(alert) and contains_any(alert, needles):
            linked.append((alert, ts, idx))
            continue
        # Control-receipt instrumentation: benchmark-only, never a deception alert.
        if in_receipt_range(rid, family) or RECEIPT_GROUP in rule_groups(alert):
            receipts.append((alert, ts, idx))
    linked.sort(key=lambda t: t[1])
    receipts.sort(key=lambda t: t[1])
    matched = len(linked)
    receipt_count = len(receipts)
    cls = trial["expectedClass"]
    if cls == "positive":
        outcome = "TP" if matched else "FN"
        telemetry_received = bool(matched)
    elif cls == "control":
        if matched:
            outcome = "FP"
        elif receipt_count:
            outcome = "TN"
        else:
            # A control with no independent receipt evidence is not a confirmed true
            # negative: the interaction may never have reached Wazuh. It is reported
            # separately and fails the receipt criterion.
            outcome = "UNVERIFIED"
        telemetry_received = bool(receipt_count)
    else:
        outcome = "WARMUP_LINKED" if matched else "WARMUP_UNLINKED"
        telemetry_received = bool(matched or receipt_count)
    latency_ms = None
    if linked:
        # latency is measured from the real trial start (may be slightly negative when the manager clock lags)
        latency_ms = int(round((linked[0][1] - started).total_seconds() * 1000))
    return {
        "trialId": trial["trialId"],
        "family": family,
        "expectedClass": cls,
        "bindingId": trial.get("bindingId"),
        "assetValue": trial.get("assetValue"),
        "matchNeedles": needles,
        "exitStatus": trial.get("exitStatus"),
        "startedAtUtc": trial["startedAtUtc"],
        "windowEndUtc": trial["windowEndUtc"],
        "outcome": outcome,
        "matchedAlertCount": matched,
        "duplicateAlertCount": max(0, matched - 1),
        "firstAlertLatencyMs": latency_ms,
        "linkedRuleIds": sorted({rule_id_int(a) for a, _, _ in linked}),
        "linkedAlertLineIndexes": [idx for _, _, idx in linked],
        "linkedAlertIds": [a.get("id") for a, _, _ in linked],
        "receiptAlertCount": receipt_count,
        "receiptEvidence": bool(receipt_count),
        "receiptRuleIds": sorted({rule_id_int(a) for a, _, _ in receipts}),
        "receiptAlertLineIndexes": [idx for _, _, idx in receipts],
        "receiptAlertIds": [a.get("id") for a, _, _ in receipts],
        "familyTelemetryAlertCount": family_telemetry,
        "telemetryReceived": telemetry_received,
    }


def score(trials: list[dict], alerts_raw: list[dict], manifest: dict, asset_manifest: dict[str, dict]) -> dict:
    families = {f["family"]: f for f in manifest.get("families", [])}
    ignored_cyberwarrior = 0
    alerts: list[tuple[dict, datetime | None, int]] = []
    for idx, a in enumerate(alerts_raw):
        if is_excluded_agent(a):
            ignored_cyberwarrior += 1
            continue
        alerts.append((a, alert_ts(a), idx))

    mismatches: list[dict] = []
    needles_cache: dict[tuple[str, str, str], list[str]] = {}

    def needles_for(trial: dict) -> list[str]:
        family = trial["family"]
        value = trial["assetValue"]
        binding = trial.get("bindingId") or families.get(family, {}).get("bindingId")
        key = (family, value, binding or "")
        if key in needles_cache:
            return needles_cache[key]
        asset_type = FAMILY_ASSET_TYPE.get(family)
        computed = canonicalize(asset_type, value) if asset_type else value
        canonical = computed
        if trial["expectedClass"] in ("positive", "warmup") and binding in asset_manifest:
            from_manifest = manifest_canonical(asset_manifest[binding])
            if from_manifest:
                if from_manifest != computed:
                    mismatches.append({"trialId": trial["trialId"], "bindingId": binding,
                                       "manifestCanonical": from_manifest, "scorerCanonical": computed})
                canonical = from_manifest  # compiled manifest is authoritative for deception assets
        # CONTRACT section 6: a positive trial links on the canonical value OR
        # the bindingId; a control trial is FP only if "the same linkage holds
        # for the control's canonical value" -- the bindingId is NOT a needle
        # for controls (a late positive alert carrying only the bindingId in a
        # control window must not be scored FP against the control).
        if trial["expectedClass"] == "control":
            needles = [canonical]
        else:
            needles = [canonical] + ([binding] if binding else [])
        needles_cache[key] = needles
        return needles

    scored: list[dict] = []
    warmups: list[dict] = []
    for t in trials:
        result = score_trial(t, alerts, needles_for(t))
        (warmups if t["expectedClass"] == "warmup" else scored).append(result)

    def confusion(rows: list[dict]) -> dict:
        c = {"TP": 0, "TN": 0, "FP": 0, "FN": 0, "UNVERIFIED": 0}
        for r in rows:
            if r["outcome"] in c:
                c[r["outcome"]] += 1
        c["positives"] = c["TP"] + c["FN"]
        c["controls"] = c["TN"] + c["FP"] + c["UNVERIFIED"]
        c["trials"] = len(rows)
        c["completed"] = sum(1 for r in rows if r["exitStatus"] == 0)
        c["failed"] = sum(1 for r in rows if r["exitStatus"] != 0)
        c["interactionCompletionRate"] = (c["completed"] / len(rows)) if rows else None
        c["telemetryReceived"] = sum(1 for r in rows if r["telemetryReceived"])
        c["telemetryReceiptRate"] = (c["telemetryReceived"] / len(rows)) if rows else None
        c["deceptionAlertRate"] = (c["TP"] / c["positives"]) if c["positives"] else None
        c["controlReceipts"] = sum(1 for r in rows if r["expectedClass"] == "control" and r["receiptEvidence"])
        c["controlDeceptionAlerts"] = sum(1 for r in rows if r["expectedClass"] == "control" and r["matchedAlertCount"] > 0)
        c["duplicateAlertsTotal"] = sum(r["duplicateAlertCount"] for r in rows)
        return c

    per_family: dict[str, dict] = {}
    for fam in sorted({r["family"] for r in scored}):
        per_family[fam] = confusion([r for r in scored if r["family"] == fam])
    overall = confusion(scored)

    # Diagnostics: shadowmatrix-group alerts from the sensor that no measured or
    # warm-up trial claimed (possible leakage / window problems).
    claimed = {idx for r in scored + warmups for idx in r["linkedAlertLineIndexes"]}
    unattributed = [
        {"lineIndex": idx, "ruleId": rule_id_int(a), "timestamp": a.get("timestamp"), "agent": agent_name(a)}
        for a, _, idx in alerts
        if REQUIRED_GROUP in rule_groups(a) and idx not in claimed
    ]
    claimed_receipts = {idx for r in scored + warmups for idx in r["receiptAlertLineIndexes"]}
    unattributed_receipts = [
        {"lineIndex": idx, "ruleId": rule_id_int(a), "timestamp": a.get("timestamp"), "agent": agent_name(a)}
        for a, _, idx in alerts
        if RECEIPT_GROUP in rule_groups(a) and idx not in claimed_receipts
    ]

    return {
        "ruleRanges": {k: list(v) for k, v in RULE_RANGES.items()},
        "receiptRuleRanges": {k: list(v) for k, v in RECEIPT_RANGES.items()},
        "linkage": {
            "requiredGroup": REQUIRED_GROUP,
            "receiptGroup": RECEIPT_GROUP,
            "sensorAgentName": SENSOR_AGENT_NAME,
            "window": "[startedAtUtc - skewToleranceSeconds, windowEndUtc] inclusive",
            "skewToleranceSeconds": SKEW_TOLERANCE_SECONDS,
            "valueMatch": "canonical asset value OR bindingId (positive/warm-up trials; controls: canonical control value only) as substring of full_log or any string field (recursive)",
            "controlReceipt": "a control trial is TN only with independent control-receipt evidence; otherwise UNVERIFIED; it is FP only when a deception_asset alert links to the control's canonical value",
        },
        "alertsLoaded": len(alerts_raw),
        "alertsIgnoredCyberwarrior": ignored_cyberwarrior,
        "canonicalMismatches": mismatches,
        "trials": scored,
        "warmupTrials": warmups,
        "perFamily": per_family,
        "overall": overall,
        "unattributedShadowmatrixAlerts": unattributed,
        "unattributedReceiptAlerts": unattributed_receipts,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--trials", required=True, help="results/measured/<runId>/trials.jsonl")
    ap.add_argument("--alerts", required=True, help="results/measured/<runId>/raw-alerts.jsonl")
    ap.add_argument("--manifest", required=True, help="inputs/trial-manifest.json")
    ap.add_argument("--asset-manifest", help="config/cdb/compiled-asset-manifest.json (canonical deception values)")
    ap.add_argument("--out", required=True, help="scored.json")
    args = ap.parse_args(argv)

    trials_path, alerts_path, manifest_path = Path(args.trials), Path(args.alerts), Path(args.manifest)
    asset_path = Path(args.asset_manifest) if args.asset_manifest else None
    trials, trial_errors = load_jsonl(trials_path)
    alerts_raw, alert_errors = load_jsonl(alerts_path)
    with manifest_path.open("r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    asset_manifest = load_asset_manifest(asset_path)

    result = score(trials, alerts_raw, manifest, asset_manifest)
    result = {
        "tool": "score_trials.py",
        "scoredAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "runId": trials[0].get("runId") if trials else None,
        "inputs": {
            "trials": {"path": str(trials_path), "sha256": sha256_file(trials_path), "records": len(trials), "parseErrors": trial_errors},
            "alerts": {"path": str(alerts_path), "sha256": sha256_file(alerts_path), "records": len(alerts_raw), "parseErrors": alert_errors},
            "manifest": {"path": str(manifest_path), "sha256": sha256_file(manifest_path)},
            "assetManifest": {"path": str(asset_path) if asset_path else None,
                              "sha256": sha256_file(asset_path) if asset_path and asset_path.exists() else None,
                              "bindings": len(asset_manifest)},
        },
        **result,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
        fh.write("\n")
    o = result["overall"]
    print(f"scored {o['trials']} trials: TP={o['TP']} TN={o['TN']} FP={o['FP']} FN={o['FN']} "
          f"UNVERIFIED={o['UNVERIFIED']} interactionCompletionRate={o['interactionCompletionRate']} "
          f"telemetryReceiptRate={o['telemetryReceiptRate']} deceptionAlertRate={o['deceptionAlertRate']} "
          f"warmups={len(result['warmupTrials'])} -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
