#!/usr/bin/env python3
"""Export agent-002 alert documents from the Wazuh indexer for reconciliation.

Runs ON the Wazuh manager (wazuh414-dev) with sudo/root because the indexer
credential is read from the local Wazuh install tarball (never passed on the
command line and never written into results).

Writes:
  --out            one JSON object per line: the indexer ``_source`` document,
                   with two non-invasive annotations ``_index`` and ``_docId``
                   (prefixed keys) so the exact source is still identifiable.
  --report         export-indexer-report.json: query transcript, window,
                   total hits, counts per rule.id, agent sanity checks.

Only documents whose ``agent.name`` is exactly the sensor agent are requested,
and the report asserts that no document belongs to agent 001
(``cyberwarrior``). If any is seen, the export fails.

Python 3.12 standard library only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import ssl
import sys
import tarfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_TAR = "/home/vagrant/wazuh-install-files.tar"
PASSWORDS_MEMBER = "wazuh-install-files/wazuh-passwords.txt"
SENSOR_AGENT_NAME = "shadowmatrix-linux-sensor"
EXCLUDED_AGENT_ID = "001"
MAX_DOCS = 10000


def parse_ts(value: str) -> datetime:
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


def credential_from_tar(tar_path: str, username: str = "admin") -> tuple[str, str]:
    """Return (username, password) for ``username`` from the Wazuh install tarball."""
    with tarfile.open(tar_path, "r") as tf:
        member = tf.extractfile(PASSWORDS_MEMBER)
        if member is None:
            raise SystemExit(f"{PASSWORDS_MEMBER} not found in {tar_path}")
        text = member.read().decode("utf-8", "replace")
    blocks = re.split(r"\n(?=\s*#)", text)
    for block in blocks:
        m_user = re.search(r"indexer_username:\s*'([^']+)'", block)
        m_pass = re.search(r"indexer_password:\s*'([^']+)'", block)
        if m_user and m_pass and m_user.group(1) == username:
            return m_user.group(1), m_pass.group(1)
    raise SystemExit(f"no indexer_username {username!r} in {PASSWORDS_MEMBER}")


def http_json(url: str, user: str, password: str, body: dict | None, timeout: int = 60) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if body is not None else "GET")
    req.add_header("Content-Type", "application/json")
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    req.add_header("Authorization", f"Basic {token}")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"indexer HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:500]}")


def load_bounds(trials_path: Path, pad: int) -> tuple[datetime, datetime]:
    starts, ends = [], []
    with trials_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            starts.append(parse_ts(rec["startedAtUtc"]))
            ends.append(parse_ts(rec["windowEndUtc"]))
    if not starts:
        raise SystemExit(f"no trials in {trials_path}")
    return min(starts) - timedelta(seconds=pad), max(ends) + timedelta(seconds=pad)


def export(base: str, user: str, password: str, trials_path: Path, pad: int, out_path: Path,
           report_path: Path, run_id: str | None) -> dict:
    lower, upper = load_bounds(trials_path, pad)
    query = {
        "size": MAX_DOCS,
        "sort": [{"@timestamp": "asc"}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"agent.name": SENSOR_AGENT_NAME}},
                    {"range": {"@timestamp": {"gte": fmt_utc(lower), "lte": fmt_utc(upper)}}},
                ]
            }
        },
        "aggs": {"by_rule": {"terms": {"field": "rule.id", "size": 100}}},
    }
    url = f"{base}/wazuh-alerts-*/_search?ignore_unavailable=true"
    transcript = {"url": url, "method": "POST", "body": query,
                  "lowerBoundUtc": fmt_utc(lower), "upperBoundUtc": fmt_utc(upper)}
    resp = http_json(url, user, password, query)
    hits = resp.get("hits", {}).get("hits", [])
    total = resp.get("hits", {}).get("total", {})
    total_value = total.get("value") if isinstance(total, dict) else total
    if total_value and total_value > MAX_DOCS:
        raise SystemExit(f"indexer returned {total_value} hits > MAX_DOCS={MAX_DOCS}; implement pagination before trusting this export")

    rule_counts: dict[str, int] = {}
    agent_names: dict[str, int] = {}
    agent_ids: dict[str, int] = {}
    excluded = 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for h in hits:
            src = h.get("_source", {})
            agent = src.get("agent", {}) if isinstance(src.get("agent"), dict) else {}
            agent_names[str(agent.get("name"))] = agent_names.get(str(agent.get("name")), 0) + 1
            agent_ids[str(agent.get("id"))] = agent_ids.get(str(agent.get("id")), 0) + 1
            if str(agent.get("id", "")) == EXCLUDED_AGENT_ID:
                excluded += 1
            rule = src.get("rule", {}) if isinstance(src.get("rule"), dict) else {}
            rid = str(rule.get("id"))
            rule_counts[rid] = rule_counts.get(rid, 0) + 1
            annotated = dict(src)
            annotated["_index"] = h.get("_index")
            annotated["_docId"] = h.get("_id")
            fh.write(json.dumps(annotated, separators=(",", ":"), ensure_ascii=False) + "\n")

    aggs = {b["key"]: b["doc_count"] for b in resp.get("aggregations", {}).get("by_rule", {}).get("buckets", [])}
    report = {
        "tool": "export_indexer_alerts.py",
        "runId": run_id,
        "exportedAtUtc": fmt_utc(datetime.now(timezone.utc)),
        "indexerBase": base,
        "queryTranscript": transcript,
        "totalHits": total_value,
        "documentsWritten": len(hits),
        "countsPerRuleId": dict(sorted(rule_counts.items(), key=lambda kv: (len(kv[0]), kv[0]))),
        "aggregationCountsPerRuleId": aggs,
        "agentNames": agent_names,
        "agentIds": agent_ids,
        "excludedCyberwarrior": excluded,
        "outputPath": str(out_path),
        "outputSha256": sha256_file(out_path),
        "trialsPath": str(trials_path),
        "trialsSha256": sha256_file(trials_path),
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")
    if excluded:
        raise SystemExit(f"indexer export contained {excluded} agent-001 document(s); refusing (owner constraint)")
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="https://127.0.0.1:9200", help="indexer base URL")
    ap.add_argument("--credential-tar", default=DEFAULT_TAR, help="Wazuh install tarball holding wazuh-passwords.txt")
    ap.add_argument("--user", default="admin", help="indexer username (default admin)")
    ap.add_argument("--password-env", default=None, help="read the password from this environment variable instead of the tarball")
    ap.add_argument("--trials", required=True, help="trials.jsonl copied from the sensor")
    ap.add_argument("--pad-seconds", type=int, default=5)
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--out", required=True, help="indexer-alerts.jsonl")
    ap.add_argument("--report", required=True, help="export-indexer-report.json")
    args = ap.parse_args(argv)

    if args.password_env:
        import os
        password = os.environ.get(args.password_env)
        if not password:
            raise SystemExit(f"environment variable {args.password_env!r} is empty")
        user = args.user
    else:
        user, password = credential_from_tar(args.credential_tar, args.user)
    report = export(args.base, user, password, Path(args.trials), args.pad_seconds,
                    Path(args.out), Path(args.report), args.run_id)
    print(json.dumps({"documentsWritten": report["documentsWritten"],
                      "countsPerRuleId": report["countsPerRuleId"],
                      "excludedCyberwarrior": report["excludedCyberwarrior"],
                      "outputSha256": report["outputSha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
