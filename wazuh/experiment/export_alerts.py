#!/usr/bin/env python3
"""ShadowMatrix Planner-to-Wazuh benchmark: raw alert exporter.

Runs ON the Wazuh manager (wazuh414-dev, 192.168.56.21) with sudo, because
/var/ossec/logs/alerts/alerts.json is root/wazuh readable only.

Python 3.12 standard library only.

What it does (CONTRACT.md section 6, ``raw-alerts.jsonl``):

* Streams one or more alert files line by line (a file can be large; it is
  never loaded into memory) and parses each line as JSON. ``--alerts`` may be
  given several times; files are read in the order given and a ``.gz`` file
  (Wazuh's rotated ``/var/ossec/logs/alerts/<yyyy>/<Mon>/ossec-alerts-<dd>.json.gz``)
  is decompressed transparently. This matters because Wazuh rotates
  ``alerts.json`` daily at 00:00 UTC: a run that crosses midnight has its
  early alerts in the rotated file and its late alerts in ``alerts.json``.
* Computes the filter bounds from ``trials.jsonl`` (copied from the sensor):
  ``[min(startedAtUtc) - pad, max(windowEndUtc) + pad]`` with ``--pad-seconds``
  (default 5). Warm-up trials are included in the bounds on purpose.
* EXCLUDES every alert whose ``agent.name == "cyberwarrior"`` or
  ``agent.id == "001"`` (the Windows host agent, out of scope by owner
  constraint) and counts them, regardless of timestamp.
* Keeps lines whose ``timestamp`` (falling back to ``@timestamp``) lies within
  the bounds and writes them VERBATIM: the original line bytes, not a
  re-serialization. A missing trailing newline on the last line is added.
* Coverage check: records the earliest and latest parseable alert timestamp
  seen across all input files. If the earliest timestamp is LATER than the
  lower bound, the input cannot prove it covers the start of the run (the
  usual cause is a rotation during the run) and the export FAILS with exit
  status 3 after writing the report, unless ``--allow-coverage-gap`` is given
  (for a manager that genuinely had no alerts before the run). Missing
  pre-run alerts would otherwise silently become false negatives, which the
  protocol forbids correcting after the fact.
* Writes ``export-report.json`` with all counts, the exact filter bounds, the
  SHA-256 of the output file and of every input file.

``--indexer-check`` was historically a placeholder; the indexer cross-check is
now performed by two separate, purpose-built tools so no report can pretend it
happened: ``experiment/export_indexer_alerts.py`` (runs on the manager, exports
agent-002 indexer documents) and ``experiment/reconcile_indexer.py`` (runs on
the host, reconciles manager alerts against indexed documents).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

EXCLUDED_AGENT_NAME = "cyberwarrior"
EXCLUDED_AGENT_ID = "001"
DEFAULT_ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
ROTATED_ALERTS_GLOB = "/var/ossec/logs/alerts/<yyyy>/<Mon>/ossec-alerts-<dd>.json[.gz]"
EXIT_COVERAGE_GAP = 3


def parse_ts(value: str) -> datetime:
    """Parse Wazuh/trial timestamps: '2026-09-10T19:44:11.123+0000' or '...Z'."""
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def fmt_utc(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def open_alerts(path: Path):
    """Open an alerts file for binary line iteration; ``.gz`` is decompressed."""
    if path.suffix.lower() == ".gz":
        return gzip.open(path, "rb")
    return path.open("rb")


def load_trial_bounds(trials_path: Path) -> tuple[datetime, datetime, int]:
    starts: list[datetime] = []
    ends: list[datetime] = []
    count = 0
    with trials_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            starts.append(parse_ts(rec["startedAtUtc"]))
            ends.append(parse_ts(rec["windowEndUtc"]))
            count += 1
    if not starts:
        raise SystemExit(f"no trial records in {trials_path}")
    return min(starts), max(ends), count


def alert_timestamp(alert: dict) -> str | None:
    ts = alert.get("timestamp")
    if isinstance(ts, str):
        return ts
    ts = alert.get("@timestamp")
    if isinstance(ts, str):
        return ts
    return None


def is_excluded_agent(alert: dict) -> bool:
    agent = alert.get("agent")
    if not isinstance(agent, dict):
        return False
    return agent.get("name") == EXCLUDED_AGENT_NAME or str(agent.get("id", "")) == EXCLUDED_AGENT_ID


def _as_path_list(alerts_paths) -> list[Path]:
    if isinstance(alerts_paths, (str, Path)):
        return [Path(alerts_paths)]
    return [Path(p) for p in alerts_paths]


def export(alerts_paths, trials_path: Path, pad_seconds: int, out_path: Path, report_path: Path,
           run_id: str | None = None, allow_coverage_gap: bool = False) -> dict:
    """Export verbatim in-window alert lines from one or more alert files.

    ``alerts_paths`` is a Path or an ordered list of Paths (rotated file(s)
    first, then the live ``alerts.json``). The report is always written; a
    coverage gap raises SystemExit(EXIT_COVERAGE_GAP) afterwards unless
    ``allow_coverage_gap`` is set.
    """
    paths = _as_path_list(alerts_paths)
    if not paths:
        raise SystemExit("at least one --alerts path is required")
    min_start, max_end, trial_count = load_trial_bounds(trials_path)
    lower = min_start - timedelta(seconds=pad_seconds)
    upper = max_end + timedelta(seconds=pad_seconds)

    counts = {
        "totalLinesScanned": 0,
        "blankLines": 0,
        "parseErrors": 0,
        "missingTimestamp": 0,
        "badTimestamp": 0,
        "excludedCyberwarrior": 0,          # all cyberwarrior alerts in the file(s), any time
        "excludedCyberwarriorInWindow": 0,  # subset that would otherwise have been kept
        "excludedOutOfWindow": 0,
        "excludedBeforeWindow": 0,          # subset of out-of-window: earlier than the lower bound
        "excludedAfterWindow": 0,           # subset of out-of-window: later than the upper bound
        "kept": 0,
    }
    combined_hash = hashlib.sha256()
    inputs: list[dict] = []
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    out_path.parent.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    with out_path.open("wb") as dst:
        for alerts_path in paths:
            file_hash = hashlib.sha256()
            file_lines = 0
            file_kept = 0
            file_first: datetime | None = None
            file_last: datetime | None = None
            with open_alerts(alerts_path) as src:
                for raw in src:
                    combined_hash.update(raw)
                    file_hash.update(raw)
                    counts["totalLinesScanned"] += 1
                    file_lines += 1
                    if not raw.strip():
                        counts["blankLines"] += 1
                        continue
                    try:
                        alert = json.loads(raw.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        counts["parseErrors"] += 1
                        continue
                    if not isinstance(alert, dict):
                        counts["parseErrors"] += 1
                        continue
                    ts_raw = alert_timestamp(alert)
                    in_window = None
                    ts = None
                    if ts_raw is None:
                        counts["missingTimestamp"] += 1
                    else:
                        try:
                            ts = parse_ts(ts_raw)
                            in_window = lower <= ts <= upper
                        except ValueError:
                            counts["badTimestamp"] += 1
                    if ts is not None:
                        if file_first is None or ts < file_first:
                            file_first = ts
                        if file_last is None or ts > file_last:
                            file_last = ts
                    if is_excluded_agent(alert):
                        counts["excludedCyberwarrior"] += 1
                        if in_window:
                            counts["excludedCyberwarriorInWindow"] += 1
                        continue
                    if not in_window:
                        counts["excludedOutOfWindow"] += 1
                        if ts is not None:
                            if ts < lower:
                                counts["excludedBeforeWindow"] += 1
                            else:
                                counts["excludedAfterWindow"] += 1
                        continue
                    # Verbatim: write the original bytes untouched (ensure newline termination).
                    dst.write(raw if raw.endswith(b"\n") else raw + b"\n")
                    counts["kept"] += 1
                    file_kept += 1
            inputs.append({
                "path": str(alerts_path),
                "compressed": alerts_path.suffix.lower() == ".gz",
                "sizeBytes": alerts_path.stat().st_size,
                "sha256": sha256_file(alerts_path),                 # hash of the file as stored on disk
                "contentSha256": file_hash.hexdigest(),             # hash of the (decompressed) line bytes scanned
                "linesScanned": file_lines,
                "kept": file_kept,
                "firstTimestampUtc": fmt_utc(file_first) if file_first else None,
                "lastTimestampUtc": fmt_utc(file_last) if file_last else None,
            })
            if file_first is not None and (first_ts is None or file_first < first_ts):
                first_ts = file_first
            if file_last is not None and (last_ts is None or file_last > last_ts):
                last_ts = file_last
    ended = datetime.now(timezone.utc)

    # Coverage: the input must contain at least one alert dated at or before the
    # lower bound, otherwise it cannot be shown to cover the start of the run
    # (typical cause: alerts.json rotated at 00:00 UTC during the run).
    covers_start = first_ts is not None and first_ts <= lower
    covers_end = last_ts is not None and last_ts >= upper
    coverage = {
        "firstTimestampUtc": fmt_utc(first_ts) if first_ts else None,
        "lastTimestampUtc": fmt_utc(last_ts) if last_ts else None,
        "lowerBoundUtc": fmt_utc(lower),
        "upperBoundUtc": fmt_utc(upper),
        "coversRunStart": covers_start,
        "coversRunEnd": covers_end,
        "ok": covers_start,
        "allowCoverageGap": allow_coverage_gap,
        "rotationNote": "Wazuh rotates alerts.json daily at 00:00 UTC; if coversRunStart is false, add the rotated file "
                        f"({ROTATED_ALERTS_GLOB}) for the run start date as an additional --alerts argument BEFORE alerts.json and rerun",
    }

    report = {
        "tool": "export_alerts.py",
        "runId": run_id,
        "exportedAtUtc": fmt_utc(ended),
        "durationSeconds": round((ended - started).total_seconds(), 3),
        "host": platform.node(),
        "pythonVersion": sys.version,
        "alertsPath": ", ".join(str(p) for p in paths),
        "alertsPaths": [str(p) for p in paths],
        "alertsInputs": inputs,
        "alertsSizeBytes": sum(i["sizeBytes"] for i in inputs),
        "alertsSha256": combined_hash.hexdigest(),   # hash of all scanned line bytes, in input order
        "trialsPath": str(trials_path),
        "trialsSha256": sha256_file(trials_path),
        "trialRecords": trial_count,
        "filter": {
            "description": "keep alert iff timestamp within [minStartedAtUtc - pad, maxWindowEndUtc + pad] AND NOT (agent.name == 'cyberwarrior' OR agent.id == '001'); lines written verbatim; input files concatenated in the order given",
            "timestampField": "timestamp (fallback @timestamp)",
            "padSeconds": pad_seconds,
            "trialsMinStartedAtUtc": fmt_utc(min_start),
            "trialsMaxWindowEndUtc": fmt_utc(max_end),
            "lowerBoundUtc": fmt_utc(lower),
            "upperBoundUtc": fmt_utc(upper),
            "excludedAgentName": EXCLUDED_AGENT_NAME,
            "excludedAgentId": EXCLUDED_AGENT_ID,
        },
        "counts": counts,
        "coverage": coverage,
        "outputPath": str(out_path),
        "outputSha256": sha256_file(out_path),
        "outputSizeBytes": out_path.stat().st_size,
        "indexerCheck": "separate tools: export_indexer_alerts.py + reconcile_indexer.py",
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")
    if not covers_start and not allow_coverage_gap:
        raise SystemExit(EXIT_COVERAGE_GAP)
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts", action="append", default=None,
                    help=f"alert file; repeatable, read in the order given; .gz accepted (default {DEFAULT_ALERTS_PATH}). "
                         f"If alerts.json rotated during the run, give the rotated file ({ROTATED_ALERTS_GLOB}) first, then alerts.json")
    ap.add_argument("--trials", required=True, help="trials.jsonl copied from the sensor VM")
    ap.add_argument("--pad-seconds", type=int, default=5, help="padding added on both sides of the trial bounds (default 5)")
    ap.add_argument("--run-id", default=None, help="runId recorded in export-report.json (informational)")
    ap.add_argument("--out", default="raw-alerts.jsonl", help="output file of verbatim alert lines")
    ap.add_argument("--report", default="export-report.json", help="export report path")
    ap.add_argument("--allow-coverage-gap", action="store_true",
                    help="do not fail when no alert dated at or before the lower bound exists in the input (only for a manager that had no alerts before the run)")
    args = ap.parse_args(argv)

    alerts_paths = [Path(p) for p in (args.alerts or [DEFAULT_ALERTS_PATH])]
    for alerts_path in alerts_paths:
        if not alerts_path.exists():
            raise SystemExit(f"alerts file not found: {alerts_path}")
        if not os.access(alerts_path, os.R_OK):
            raise SystemExit(f"alerts file not readable: {alerts_path} (run with sudo)")

    try:
        report = export(alerts_paths, Path(args.trials), args.pad_seconds, Path(args.out), Path(args.report),
                        run_id=args.run_id, allow_coverage_gap=args.allow_coverage_gap)
    except SystemExit as exc:
        if exc.code == EXIT_COVERAGE_GAP:
            print(f"COVERAGE GAP: no alert dated at or before the lower bound was found in {', '.join(str(p) for p in alerts_paths)}. "
                  f"alerts.json probably rotated (00:00 UTC) during or just before the run; rerun adding the rotated file "
                  f"({ROTATED_ALERTS_GLOB}) as an extra --alerts BEFORE alerts.json. Report written to {args.report}. "
                  f"Use --allow-coverage-gap only if the manager provably had no alerts before the run.", file=sys.stderr)
        raise
    print(json.dumps({"kept": report["counts"]["kept"],
                      "excludedCyberwarrior": report["counts"]["excludedCyberwarrior"],
                      "excludedOutOfWindow": report["counts"]["excludedOutOfWindow"],
                      "parseErrors": report["counts"]["parseErrors"],
                      "inputs": len(report["alertsInputs"]),
                      "coversRunStart": report["coverage"]["coversRunStart"],
                      "outputSha256": report["outputSha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
