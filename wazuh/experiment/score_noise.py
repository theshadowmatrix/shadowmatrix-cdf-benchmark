#!/usr/bin/env python3
"""ShadowMatrix Planner-to-Wazuh benchmark: independent scorer for the benign-traffic (noise) run.

Runs on the host. Reads ONLY noise-events.jsonl (sensor runner output),
raw-alerts.jsonl (alerts.json cut to the run window by export_alerts.py),
raw-archives.jsonl (archives.json cut to the same window by export_alerts.py)
and inputs/noise-manifest.json. It imports nothing from adapter/ or any planner
code. Python 3.12 standard library only.

Definitions
-----------
deception alert   an alert whose rule.groups contains "deception_asset", whose
                  rule.id lies in 110100-110149 and whose agent.name is the
                  sensor agent. This is the deployable deception policy.
receipt alert     rule.groups contains "shadowmatrix_benchmark_control_receipt"
                  (benchmark instrumentation, never counted as deception).
source record     an archives.json record that belongs to the event's telemetry
                  source (W1 nginx JSON with shadowmatrix_sensor
                  localstack_proxy_json; W2 PostgreSQL JSON with the
                  postgresql_jsonlog label; W3 decoder
                  shadowmatrix-bind9-querylog; W4 decoder syscheck*; W5 decoder
                  auditd*).

Attribution (causal, most-recent-first)
  A record (alert or archive line) of family F is attributed to the most recent
  event of family F whose startedAtUtc <= record timestamp <= windowEndUtc and
  whose needles occur in the record. Only if no event qualifies is the 2 s
  cross-host clock tolerance applied (startedAtUtc - 2 s <= timestamp). Each
  record is therefore attributed to exactly one event or to none. This follows
  causality (an alert follows the command that caused it) and does not rely on
  gaps between events being longer than manager latency.

Per event (classes A, B, C; predeclared expectedAlert=false)
  telemetry   "observed" if at least one source record of the family contains a
              needle inside the window; "none" otherwise. sourceRecordsInWindow
              additionally counts every source record of the family in the
              window regardless of needle (needle-independent evidence).
              Events with expectedTelemetry "none" are reported but their
              missing telemetry is not a defect.
  outcome     FP if a deception alert of the family contains a needle inside
              the window; otherwise PASS.

Per event (class D; predeclared expectedAlert=true)
  outcome     "alert-as-expected" if a deception alert of the family contains a
              needle inside the window, else "no-alert" (reported, not a
              failure of the noise criterion).

Global
  totalDeceptionAlerts          all deception alerts in the exported window
  attributedToClassD            attributed to a class-D event
  attributedToClassesABC        attributed to a class A-C event (false positives)
  unattributedDeceptionAlerts   the remainder (must be 0 for the criterion)
  criterionMet                  FP == 0 for classes A-C AND unattributed == 0
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

SENSOR_AGENT = "shadowmatrix-linux-sensor"
SKEW_TOLERANCE_SECONDS = 2.0
DECEPTION_RANGE = (110100, 110149)
RULE_RANGES = {"W1": (110100, 110109), "W2": (110110, 110119), "W3": (110120, 110129),
               "W4": (110130, 110139), "W5": (110140, 110149)}


def parse_ts(v: str) -> datetime:
    v = v.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    if len(v) > 6 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def load_jsonl(path: Path) -> list[dict]:
    out = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_strings(v)


def record_ts(rec: dict) -> datetime | None:
    v = rec.get("timestamp") or rec.get("@timestamp")
    try:
        return parse_ts(v) if v else None
    except ValueError:
        return None


def rule_id(rec: dict) -> int | None:
    try:
        return int(rec.get("rule", {}).get("id"))
    except (TypeError, ValueError):
        return None


def groups(rec: dict) -> list[str]:
    return list(rec.get("rule", {}).get("groups") or [])


def is_sensor(rec: dict) -> bool:
    return rec.get("agent", {}).get("name") == SENSOR_AGENT


def is_cyberwarrior(rec: dict) -> bool:
    ag = rec.get("agent", {})
    return ag.get("name") == "cyberwarrior" or ag.get("id") == "001"


def is_deception_alert(rec: dict) -> bool:
    rid = rule_id(rec)
    return is_sensor(rec) and rid is not None and DECEPTION_RANGE[0] <= rid <= DECEPTION_RANGE[1] \
        and "deception_asset" in groups(rec)


def is_receipt_alert(rec: dict) -> bool:
    return is_sensor(rec) and "shadowmatrix_benchmark_control_receipt" in groups(rec)


def family_of_rule(rid: int | None) -> str | None:
    for fam, (lo, hi) in RULE_RANGES.items():
        if rid is not None and lo <= rid <= hi:
            return fam
    return None


def source_family(rec: dict) -> str | None:
    """Classify an archives.json record by telemetry source."""
    if not is_sensor(rec):
        return None
    data = rec.get("data") or {}
    dec = (rec.get("decoder") or {}).get("name") or ""
    labels = rec.get("labels") or {}
    if data.get("shadowmatrix_sensor") == "localstack_proxy_json" or rec.get("shadowmatrix_sensor") == "localstack_proxy_json":
        return "W1"
    if data.get("shadowmatrix_sensor") == "postgresql_jsonlog" or rec.get("shadowmatrix_sensor") == "postgresql_jsonlog" \
            or labels.get("shadowmatrix_sensor") == "postgresql_jsonlog" or "postgresql_timestamp" in data:
        return "W2"
    if dec == "shadowmatrix-bind9-querylog":
        return "W3"
    if dec.startswith("syscheck") or "syscheck" in rec:
        return "W4"
    if dec.startswith("auditd") or "audit" in data:
        return "W5"
    return None


def contains_needle(rec: dict, needles: list[str]) -> str | None:
    if not needles:
        return None
    for s in iter_strings(rec):
        for n in needles:
            if n in s:
                return n
    return None


def alert_detail(a: dict, needle: str) -> dict:
    sc = a.get("syscheck") or {}
    return {"alertId": a.get("id"), "timestamp": a.get("timestamp"), "ruleId": rule_id(a), "needle": needle,
            "description": a.get("rule", {}).get("description"),
            "fullLogHead": (a.get("full_log") or "")[:160],
            "syscheck": {k: sc.get(k) for k in ("path", "event", "changed_attributes", "perm_before", "perm_after")} if sc else None}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--events", required=True, help="noise-events.jsonl")
    ap.add_argument("--alerts", required=True, help="raw-alerts.jsonl (window cut of alerts.json)")
    ap.add_argument("--archives", required=True, help="raw-archives.jsonl (window cut of archives.json)")
    ap.add_argument("--manifest", required=True, help="inputs/noise-manifest.json")
    ap.add_argument("--out", required=True, help="scored-noise.json")
    ap.add_argument("--out-md", help="optional Markdown summary")
    args = ap.parse_args(argv)

    events = load_jsonl(Path(args.events))
    alerts_all = load_jsonl(Path(args.alerts))
    archives_all = load_jsonl(Path(args.archives))
    json.loads(Path(args.manifest).read_text(encoding="utf-8"))  # must parse; identifiers live in the events

    ignored_cw = sum(1 for a in alerts_all + archives_all if is_cyberwarrior(a))
    alerts = [a for a in alerts_all if not is_cyberwarrior(a)]
    archives = [a for a in archives_all if not is_cyberwarrior(a)]

    deception_alerts = [(i, a) for i, a in enumerate(alerts) if is_deception_alert(a)]
    receipt_alerts = [a for a in alerts if is_receipt_alert(a)]
    archives_by_family: dict[str, list[dict]] = defaultdict(list)
    for a in archives:
        fam = source_family(a)
        if fam:
            archives_by_family[fam].append(a)

    fam_events: dict[str, list[dict]] = defaultdict(list)
    for ev in events:
        fam_events[ev["family"]].append(ev)
    for lst in fam_events.values():
        lst.sort(key=lambda e: parse_ts(e["startedAtUtc"]))

    def attribute(rec: dict, fam: str) -> dict | None:
        ts = record_ts(rec)
        if ts is None:
            return None
        for tol in (0.0, SKEW_TOLERANCE_SECONDS):
            best = None
            for e in fam_events.get(fam, []):
                st = parse_ts(e["startedAtUtc"]) - timedelta(seconds=tol)
                if st <= ts <= parse_ts(e["windowEndUtc"]) and contains_needle(rec, e.get("needles") or []):
                    if best is None or parse_ts(e["startedAtUtc"]) > parse_ts(best["startedAtUtc"]):
                        best = e
            if best is not None:
                return best
        return None

    # assign every source record and every deception/receipt alert to at most one event
    tel_by_event: dict[str, list[dict]] = defaultdict(list)
    src_by_event: dict[str, int] = defaultdict(int)
    for fam, recs in archives_by_family.items():
        for a in recs:
            ts = record_ts(a)
            if ts is None:
                continue
            # needle-independent: most recent event of the family started before the record within its window
            cands = [e for e in fam_events.get(fam, []) if parse_ts(e["startedAtUtc"]) <= ts <= parse_ts(e["windowEndUtc"])]
            if cands:
                src_by_event[max(cands, key=lambda e: parse_ts(e["startedAtUtc"]))["trialId"]] += 1
            e = attribute(a, fam)
            if e is not None:
                tel_by_event[e["trialId"]].append({"timestamp": a.get("timestamp"), "needle": contains_needle(a, e.get("needles") or []),
                                                   "ruleId": rule_id(a), "decoder": (a.get("decoder") or {}).get("name")})
    dec_by_event: dict[str, list[dict]] = defaultdict(list)
    attributed_idx: set[int] = set()
    attributed_d_idx: set[int] = set()
    for i, a in deception_alerts:
        fam = family_of_rule(rule_id(a))
        e = attribute(a, fam) if fam else None
        if e is not None:
            dec_by_event[e["trialId"]].append(alert_detail(a, contains_needle(a, e.get("needles") or []) or ""))
            attributed_idx.add(i)
            if e["class"] == "D":
                attributed_d_idx.add(i)
    rec_by_event: dict[str, int] = defaultdict(int)
    for a in receipt_alerts:
        fam = None
        rid = rule_id(a)
        for f, (lo, hi) in {"W1": (110200, 110209), "W2": (110210, 110219), "W3": (110220, 110229), "W4": (110230, 110239), "W5": (110240, 110249)}.items():
            if rid is not None and lo <= rid <= hi:
                fam = f
        e = attribute(a, fam) if fam else None
        if e is not None:
            rec_by_event[e["trialId"]] += 1

    per_event = []
    for ev in events:
        fam = ev["family"]
        tel_hits = tel_by_event.get(ev["trialId"], [])
        dec_hits = dec_by_event.get(ev["trialId"], [])
        telemetry = "observed" if tel_hits else "none"
        if ev.get("expectedAlert"):
            outcome = "alert-as-expected" if dec_hits else "no-alert"
        else:
            outcome = "FP" if dec_hits else "PASS"
        exit_ok = ev["exitStatus"] == 0 or ev.get("allowNonZeroExit", False)
        expected_tel = ev.get("expectedTelemetry", "archive")
        per_event.append({
            "trialId": ev["trialId"], "eventId": ev.get("eventId"), "pass": ev.get("pass"), "family": fam,
            "class": ev["class"], "label": ev.get("label"), "expectedAlert": bool(ev.get("expectedAlert")),
            "expectedTelemetry": expected_tel, "exitStatus": ev["exitStatus"], "exitOk": exit_ok,
            "startedAtUtc": ev["startedAtUtc"], "windowEndUtc": ev["windowEndUtc"],
            "telemetry": telemetry, "telemetryRecords": len(tel_hits), "sourceRecordsInWindow": src_by_event.get(ev["trialId"], 0),
            "telemetryExpectedButMissing": expected_tel == "archive" and not tel_hits,
            "receiptAlerts": rec_by_event.get(ev["trialId"], 0), "deceptionAlerts": len(dec_hits), "deceptionAlertDetails": dec_hits,
            "outcome": outcome,
        })

    unattributed = [a for i, a in deception_alerts if i not in attributed_idx]
    fp_events = [e for e in per_event if e["outcome"] == "FP"]
    class_d = [e for e in per_event if e["class"] == "D"]
    benign = [e for e in per_event if e["class"] != "D"]

    def agg(evs):
        c = Counter(e["outcome"] for e in evs)
        return {"events": len(evs), "PASS": c.get("PASS", 0), "FP": c.get("FP", 0),
                "alertAsExpected": c.get("alert-as-expected", 0), "noAlert": c.get("no-alert", 0),
                "telemetryObserved": sum(1 for e in evs if e["telemetry"] == "observed"),
                "telemetryExpected": sum(1 for e in evs if e["expectedTelemetry"] == "archive"),
                "telemetryExpectedButMissing": sum(1 for e in evs if e["telemetryExpectedButMissing"]),
                "eventsWithAnySourceRecord": sum(1 for e in evs if e["sourceRecordsInWindow"] > 0),
                "sourceRecordsInWindow": sum(e["sourceRecordsInWindow"] for e in evs),
                "commandsFailedUnexpectedly": sum(1 for e in evs if not e["exitOk"]),
                "deceptionAlerts": sum(e["deceptionAlerts"] for e in evs),
                "receiptAlerts": sum(e["receiptAlerts"] for e in evs)}

    classes = sorted({e["class"] for e in per_event})
    by_class = {c: agg([e for e in per_event if e["class"] == c]) for c in classes}
    by_family = {f: agg([e for e in benign if e["family"] == f]) for f in RULE_RANGES}
    by_family_class = {f"{f}/{c}": agg([e for e in per_event if e["family"] == f and e["class"] == c])
                       for f in RULE_RANGES for c in classes if any(e["family"] == f and e["class"] == c for e in per_event)}

    criterion_met = len(fp_events) == 0 and len(unattributed) == 0
    result = {
        "inputs": {"events": args.events, "alerts": args.alerts, "archives": args.archives, "manifest": args.manifest},
        "definitions": {"deceptionRuleRange": DECEPTION_RANGE, "sensorAgent": SENSOR_AGENT,
                        "skewToleranceSeconds": SKEW_TOLERANCE_SECONDS,
                        "attribution": "causal: most recent same-family event with startedAt <= ts <= windowEnd whose needles occur in the record; 2 s clock tolerance only as fallback",
                        "criterion": "zero deception_asset alerts attributable to class A-C events AND zero unattributed deception_asset alerts in the exported window"},
        "counts": {"executions": len(per_event), "benignExecutions": len(benign), "classDExecutions": len(class_d),
                   "alertsInWindow": len(alerts), "archiveRecordsInWindow": len(archives),
                   "archiveRecordsBySource": {f: len(v) for f, v in sorted(archives_by_family.items())},
                   "totalDeceptionAlerts": len(deception_alerts), "attributedToClassD": len(attributed_d_idx),
                   "attributedToClassesABC": len(attributed_idx - attributed_d_idx),
                   "unattributedDeceptionAlerts": len(unattributed), "receiptAlerts": len(receipt_alerts),
                   "cyberwarriorRecordsIgnored": ignored_cw},
        "benign": agg(benign), "byClass": by_class, "byFamilyBenign": by_family, "byFamilyClass": by_family_class,
        "falsePositives": fp_events,
        "unattributedDeceptionAlerts": [alert_detail(a, "") for a in unattributed],
        "classD": [{k: e[k] for k in ("trialId", "label", "outcome", "deceptionAlerts", "deceptionAlertDetails")} for e in class_d],
        "criterionMet": criterion_met,
        "perEvent": per_event,
    }
    Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.out_md:
        L = []
        run_id = events[0]["runId"] if events else "n/a"
        L.append(f"# Noise run scoring: {run_id}\n")
        L.append(f"**Predeclared criterion met: {'yes' if criterion_met else 'NO'}** "
                 f"(FP executions={len(fp_events)}, unattributed deception alerts={len(unattributed)}).\n")
        b = result["benign"]
        L.append(f"Benign executions (classes A-C): {b['events']}; deception alerts attributed to them: {b['deceptionAlerts']} "
                 f"across {b['FP']} executions; needle telemetry observed for {b['telemetryObserved']}/{b['telemetryExpected']} executions where expected "
                 f"(missing: {b['telemetryExpectedButMissing']}); executions with any source record in window: {b['eventsWithAnySourceRecord']}/{b['events']}; "
                 f"unexpected command failures: {b['commandsFailedUnexpectedly']}.\n")
        L.append("| Class | Executions | Deception alerts | FP executions | Needle telemetry observed / expected | Any source record | Receipt alerts | Unexpected cmd failures |\n|---|---:|---:|---:|---:|---:|---:|---:|")
        for c, v in by_class.items():
            L.append(f"| {c} | {v['events']} | {v['deceptionAlerts']} | {v['FP']} | {v['telemetryObserved']}/{v['telemetryExpected']} | {v['eventsWithAnySourceRecord']} | {v['receiptAlerts']} | {v['commandsFailedUnexpectedly']} |")
        L.append("\n| Family (A-C only) | Executions | Deception alerts | FP executions | Needle telemetry observed / expected | Any source record |\n|---|---:|---:|---:|---:|---:|")
        for f, v in by_family.items():
            L.append(f"| {f} | {v['events']} | {v['deceptionAlerts']} | {v['FP']} | {v['telemetryObserved']}/{v['telemetryExpected']} | {v['eventsWithAnySourceRecord']} |")
        L.append("\n| Family / class | Executions | Deception alerts | FP executions | Needle telemetry observed / expected |\n|---|---:|---:|---:|---:|")
        for k, v in by_family_class.items():
            L.append(f"| {k} | {v['events']} | {v['deceptionAlerts']} | {v['FP']} | {v['telemetryObserved']}/{v['telemetryExpected']} |")
        L.append("\n## Class D (benign actions that touch the decoy; alert expected by design)\n")
        for e in class_d:
            L.append(f"- {e['trialId']}: {e['outcome']} ({e['deceptionAlerts']} deception alert(s)) - {e['label']}")
        L.append(f"\nTotal deception alerts in window: {len(deception_alerts)}; attributed to class D: {len(attributed_d_idx)}; "
                 f"attributed to classes A-C (false positives): {len(attributed_idx - attributed_d_idx)}; unattributed: {len(unattributed)}.")
        if fp_events:
            L.append("\n## False positives (classes A-C)\n")
            for e in fp_events:
                det = "; ".join(f"rule {d['ruleId']} at {d['timestamp'][11:23]} {d['fullLogHead'][:100]!r}" for d in e["deceptionAlertDetails"])
                L.append(f"- {e['trialId']} ({e['family']}/{e['class']}) {e['label']}: {len(e['deceptionAlertDetails'])} alert(s): {det}")
        missing = [e for e in benign if e["telemetryExpectedButMissing"]]
        if missing:
            L.append("\n## Events with expected needle telemetry not observed in archives\n")
            for e in missing:
                L.append(f"- {e['trialId']} ({e['family']}/{e['class']}): {e['label']} [family source records in window: {e['sourceRecordsInWindow']}; exit {e['exitStatus']}]")
        failed = [e for e in per_event if not e["exitOk"]]
        if failed:
            L.append("\n## Commands with unexpected non-zero exit\n")
            for e in failed:
                L.append(f"- {e['trialId']} ({e['family']}/{e['class']}): {e['label']} [exit {e['exitStatus']}]")
        Path(args.out_md).write_text("\n".join(L) + "\n", encoding="utf-8")

    print(f"criterionMet={criterion_met} executions={len(per_event)} FP={len(fp_events)} "
          f"deceptionAlerts={len(deception_alerts)} attributedToClassD={len(attributed_d_idx)} "
          f"attributedToABC={len(attributed_idx - attributed_d_idx)} unattributed={len(unattributed)}")
    return 0 if criterion_met else 1


if __name__ == "__main__":
    raise SystemExit(main())
