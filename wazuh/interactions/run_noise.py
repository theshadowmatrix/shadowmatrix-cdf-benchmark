#!/usr/bin/env python3
"""ShadowMatrix Planner-to-Wazuh benchmark: benign-traffic (noise) event runner.

Runs ON the sensor VM (shadowmatrix-linux-sensor, 192.168.56.24) as root with
/opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh sourced (W2 needs SM_W2_PASSWORD;
W4/W5 write under /opt/shadowmatrix-wazuh-lab). Never targets the manager or any
Windows host. Python 3.12 standard library only.

Reads inputs/noise-manifest.json and executes every event, in manifest order,
``passes`` times. One JSON record per event is appended (flushed) to
noise-events.jsonl. The record carries the same window fields as trials.jsonl
(``startedAtUtc``, ``endedAtUtc``, ``windowEndUtc``) so that
experiment/export_alerts.py can be reused unchanged to cut alerts.json and
archives.json to the run window.

Unlike run_trials.py, the runner does NOT wait for the window to close before
the next event: noise events are attributed by value (needles) and by source,
and the pass/fail criterion is global (zero deception_asset alerts in the
whole window for classes A-C). It sleeps ``gapSeconds`` between events.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_ms(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", required=True, help="inputs/noise-manifest.json")
    ap.add_argument("--run-id", required=True, help="e.g. noise-20260913T140000Z")
    ap.add_argument("--out", help="results/noise/<runId>/noise-events.jsonl (required unless --dry-run)")
    ap.add_argument("--classes", help="comma-separated subset of classes, e.g. A,B (default: all)")
    ap.add_argument("--passes", type=int, help="override manifest passes")
    ap.add_argument("--dry-run", action="store_true", help="print the event plan; execute nothing; write nothing")
    ap.add_argument("--syntax-check", action="store_true", help="run 'bash -n' on every command; execute nothing")
    ap.add_argument("--force", action="store_true", help="allow overwriting an existing --out file")
    args = ap.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    events = manifest["events"]
    if args.classes:
        wanted = {c.strip() for c in args.classes.split(",") if c.strip()}
        events = [e for e in events if e["class"] in wanted]
    passes = args.passes or int(manifest.get("passes", 1))
    window = int(manifest.get("windowSeconds", 30))
    gap = float(manifest.get("gapSeconds", 3))
    timeout = int(manifest.get("commandTimeoutSeconds", 60))

    ids = [e["id"] for e in events]
    if len(ids) != len(set(ids)):
        print("duplicate event ids in manifest", file=sys.stderr)
        return 2

    if args.syntax_check:
        bad = 0
        for e in events:
            r = subprocess.run(["bash", "-n", "-c", e["command"]], capture_output=True, text=True)
            if r.returncode != 0:
                bad += 1
                print(f"SYNTAX {e['id']}: {r.stderr.strip()}")
        print(f"syntax-check: {len(events)} commands, {bad} with errors")
        return 0 if bad == 0 else 1

    plan = {
        "runId": args.run_id,
        "manifest": str(args.manifest),
        "manifestSha256": hashlib.sha256(Path(args.manifest).read_bytes()).hexdigest(),
        "passes": passes,
        "windowSeconds": window,
        "gapSeconds": gap,
        "commandTimeoutSeconds": timeout,
        "eventCount": len(events),
        "totalExecutions": len(events) * passes,
        "byClass": {c: sum(1 for e in events if e["class"] == c) for c in sorted({e["class"] for e in events})},
        "byFamily": {f: sum(1 for e in events if e["family"] == f) for f in sorted({e["family"] for e in events})},
    }
    if args.dry_run:
        print(json.dumps(plan, indent=2))
        for p in range(1, passes + 1):
            for e in events:
                print(f"{e['id']}-p{p}\t{e['family']}\t{e['class']}\t{e['label']}")
        return 0

    if not args.out:
        print("--out is required unless --dry-run", file=sys.stderr)
        return 2
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"refusing to overwrite {out} (use --force)", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    if os.geteuid() != 0:
        print("warning: not running as root; W4/W5 events may fail", file=sys.stderr)
    if not os.environ.get("SM_W2_PASSWORD"):
        print("warning: SM_W2_PASSWORD is not set; W2 authenticated events will fail", file=sys.stderr)

    run_start = utc_now()
    diagnostics: list[dict] = []
    with out.open("w", encoding="utf-8") as fh:
        for p in range(1, passes + 1):
            for e in events:
                started = utc_now()
                timed_out = False
                try:
                    r = subprocess.run(["bash", "-c", e["command"]], capture_output=True, timeout=timeout)
                    rc, so, se = r.returncode, r.stdout, r.stderr
                except subprocess.TimeoutExpired as ex:
                    rc, so, se, timed_out = 124, ex.stdout or b"", ex.stderr or b"", True
                ended = utc_now()
                rec = {
                    "runId": args.run_id,
                    "trialId": f"{e['id']}-p{p}",
                    "eventId": e["id"],
                    "pass": p,
                    "family": e["family"],
                    "class": e["class"],
                    "label": e["label"],
                    "expectedClass": "noise",
                    "expectedAlert": bool(e.get("expectedAlert", False)),
                    "expectedTelemetry": e.get("expectedTelemetry", "archive"),
                    "allowNonZeroExit": bool(e.get("allowNonZeroExit", False)),
                    "needles": e.get("needles", []),
                    "command": e["command"],
                    "startedAtUtc": iso_ms(started),
                    "endedAtUtc": iso_ms(ended),
                    "exitStatus": rc,
                    "timedOut": timed_out,
                    "stdoutSha256": hashlib.sha256(so).hexdigest(),
                    "stdoutHead": so.decode("utf-8", "replace")[:200],
                    "stderrHead": se.decode("utf-8", "replace")[:200],
                    "windowEndUtc": iso_ms(ended + timedelta(seconds=window)),
                }
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                fh.flush()
                diagnostics.append({"trialId": rec["trialId"], "exitStatus": rc, "timedOut": timed_out,
                                    "durationMs": int((ended - started).total_seconds() * 1000)})
                print(f"{rec['trialId']}\texit={rc}\t{rec['label']}", flush=True)
                time.sleep(gap)
    run_end = utc_now()
    # keep the last window open before anything downstream is exported
    time.sleep(window + 5)

    plan.update({
        "runStartUtc": iso_ms(run_start),
        "runEndUtc": iso_ms(run_end),
        "lastWindowEndUtc": iso_ms(run_end + timedelta(seconds=window)),
        "uname": platform.uname()._asdict(),
        "python": sys.version,
        "euid": os.geteuid(),
        "diagnostics": diagnostics,
    })
    (out.parent / "noise-run-manifest.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    print(f"done: {len(diagnostics)} executions written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
