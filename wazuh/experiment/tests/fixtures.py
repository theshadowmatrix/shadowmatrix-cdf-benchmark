"""Synthetic fixtures for the exporter / scorer / summarizer tests.

3 families (W1, W3, W4) x (2 positives, 2 controls, 1 warm-up) = 15 trials.
Alerts are built as RAW BYTES with irregular spacing so verbatim preservation
can be asserted. Nothing here touches a real Wazuh instance; the agent
``cyberwarrior`` appears ONLY as a record that must be excluded.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPERIMENT_DIR = HERE.parent
INTERACTIONS_DIR = EXPERIMENT_DIR.parent / "interactions"
for p in (EXPERIMENT_DIR, INTERACTIONS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

RUN_ID = "wazuh-test-20260910T190000Z"
BASE = datetime(2026, 9, 10, 19, 0, 0, tzinfo=timezone.utc)
SENSOR = "shadowmatrix-linux-sensor"
WINDOW_S = 60


def z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def wz(dt: datetime) -> str:
    """Wazuh alerts.json timestamp style: +0000 offset."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}+0000"


FAMILIES = {
    "W1": {"bindingId": "bind-w1-s3-001", "sensor": "localstack_proxy_json",
           "deception": {"value": "s3://shadowmatrix-finance-decoy/acquisition-plan.pdf", "command": "families/w1.sh positive"},
           "control": {"value": "s3://shadowmatrix-public-assets/readme.txt", "command": "families/w1.sh control"}},
    "W3": {"bindingId": "bind-w3-dns-001", "sensor": "bind9_querylog",
           "deception": {"value": "vault-backup.shadow.test", "command": "families/w3.sh positive"},
           "control": {"value": "intranet-wiki.shadow.test", "command": "families/w3.sh control"}},
    "W4": {"bindingId": "bind-w4-fim-001", "sensor": "wazuh_fim",
           "deception": {"value": "/opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx", "command": "families/w4.sh positive"},
           "control": {"value": "/opt/shadowmatrix-wazuh-lab/fim/control-notes.txt", "command": "families/w4.sh control"}},
}

CANONICAL = {
    "bind-w1-s3-001": "/shadowmatrix-finance-decoy/acquisition-plan.pdf",
    "bind-w3-dns-001": "vault-backup.shadow.test",
    "bind-w4-fim-001": "/opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx",
}
W1_CONTROL_CANONICAL = "/shadowmatrix-public-assets/readme.txt"
W4_CONTROL_PATH = "/opt/shadowmatrix-wazuh-lab/fim/control-notes.txt"

# (trialId, family, class) in execution order; 90 s spacing keeps windows disjoint.
TRIAL_SPEC = [
    ("W1-WARMUP", "W1", "warmup"),
    ("W1-001", "W1", "positive"),   # TP with duplicate alert; out-of-window + cyberwarrior alerts nearby
    ("W1-002", "W1", "positive"),   # FN: no alert
    ("W1-003", "W1", "control"),    # TN: no alert
    ("W1-004", "W1", "control"),    # FP: shadowmatrix alert carrying the control canonical value
    ("W3-WARMUP", "W3", "warmup"),
    ("W3-001", "W3", "positive"),   # TP via bindingId in a nested field only
    ("W3-002", "W3", "positive"),   # FN: shadowmatrix-group alert but rule.id outside W3 range
    ("W3-003", "W3", "control"),    # TN despite an in-window alert carrying only the bindingId
    ("W3-004", "W3", "control"),    # TN
    ("W4-WARMUP", "W4", "warmup"),
    ("W4-001", "W4", "positive"),   # TP
    ("W4-002", "W4", "positive"),   # TP
    ("W4-003", "W4", "control"),    # TN: generic FIM alert (rule 550, no shadowmatrix group)
    ("W4-004", "W4", "control"),    # TN: in-range parent rule without shadowmatrix group -> telemetry only
]


def trial_times(index: int) -> tuple[datetime, datetime, datetime]:
    start = BASE + timedelta(seconds=90 * index)
    end = start + timedelta(seconds=2)
    return start, end, end + timedelta(seconds=WINDOW_S)


def build_trials() -> list[dict]:
    trials = []
    for i, (tid, fam, cls) in enumerate(TRIAL_SPEC):
        f = FAMILIES[fam]
        src = f["control"] if cls == "control" else f["deception"]
        start, end, wend = trial_times(i)
        trials.append({
            "runId": RUN_ID, "trialId": tid, "family": fam, "expectedClass": cls,
            "bindingId": f["bindingId"], "assetValue": src["value"], "action": "test",
            "command": src["command"], "startedAtUtc": z(start), "endedAtUtc": z(end),
            "exitStatus": 0, "stdoutSha256": "0" * 64, "windowEndUtc": z(wend),
        })
    return trials


def trial_index(tid: str) -> int:
    return [t[0] for t in TRIAL_SPEC].index(tid)


def alert_bytes(ts: datetime, rule_id: int, groups: list[str], full_log: str, agent_name: str = SENSOR,
                agent_id: str = "002", extra: dict | None = None, alert_id: str = "x") -> bytes:
    obj = {
        "timestamp": wz(ts), "rule": {"level": 12, "description": "test", "id": str(rule_id), "groups": groups},
        "agent": {"id": agent_id, "name": agent_name}, "manager": {"name": "wazuh414-dev"},
        "id": alert_id, "full_log": full_log, "location": "test",
    }
    if extra:
        obj.update(extra)
    # Irregular spacing: verbatim preservation must keep it exactly.
    return json.dumps(obj, separators=(",  ", " : ")).encode("utf-8")


def build_alert_lines() -> dict:
    """Return dict with 'all' (bytes lines for alerts.json, in file order),
    'expected_kept' (bytes lines the exporter must keep, in order) and counts."""
    SM = ["shadowmatrix", "deception_asset"]
    RECEIPT = ["shadowmatrix_benchmark_control_receipt", "benchmark_instrumentation"]
    lines: list[tuple[bytes, str]] = []  # (line, tag) tag in keep|oow|cw|garbage|blank

    def t(tid):
        return trial_times(trial_index(tid))

    # Before-run alert (out of window entirely).
    lines.append((alert_bytes(BASE - timedelta(minutes=10), 5501, ["pam"], "pre-run noise", alert_id="pre"), "oow"))

    s, e, w = t("W1-WARMUP")
    lines.append((alert_bytes(e + timedelta(seconds=3), 110100, SM, f'GET {CANONICAL["bind-w1-s3-001"]} 200', alert_id="wu1"), "keep"))

    s, e, w = t("W1-001")
    lines.append((alert_bytes(e + timedelta(seconds=1, milliseconds=500), 110100, SM, f'GET {CANONICAL["bind-w1-s3-001"]} 200', alert_id="a1"), "keep"))
    lines.append((alert_bytes(e + timedelta(seconds=4), 110100, SM, f'GET {CANONICAL["bind-w1-s3-001"]} 200', alert_id="a1dup"), "keep"))   # duplicate
    lines.append((alert_bytes(w + timedelta(seconds=10), 110100, SM, f'GET {CANONICAL["bind-w1-s3-001"]} 200', alert_id="a1late"), "keep"))  # in export pad? no: 10 s > pad 5 and next trial starts at +28 s -> still inside export bounds (between trials) -> kept by exporter, but outside the trial window for scorer
    lines.append((alert_bytes(e + timedelta(seconds=2), 110100, SM, f'GET {CANONICAL["bind-w1-s3-001"]} 200', agent_name="cyberwarrior", agent_id="001", alert_id="cw1"), "cw"))
    lines.append((b'this is not json\n', "garbage"))
    lines.append((b'\n', "blank"))

    s, e, w = t("W1-004")
    lines.append((alert_bytes(e + timedelta(seconds=2), 110101, SM, f"GET {W1_CONTROL_CANONICAL} 200", alert_id="fp1"), "keep"))

    s, e, w = t("W1-003")
    lines.append((alert_bytes(e + timedelta(seconds=1), 110200, RECEIPT, f"GET {W1_CONTROL_CANONICAL} 200", alert_id="rc1"), "keep"))

    s, e, w = t("W3-WARMUP")
    lines.append((alert_bytes(e + timedelta(seconds=1), 110120, SM, "query: vault-backup.shadow.test IN A", alert_id="wu3"), "keep"))

    s, e, w = t("W3-001")
    # Value only present as bindingId inside a nested decoded field; full_log lacks it.
    lines.append((alert_bytes(e + timedelta(seconds=2), 110120, SM, "client query received",
                              extra={"data": {"shadowmatrix": {"binding": "bind-w3-dns-001"}}}, alert_id="a3"), "keep"))

    s, e, w = t("W3-002")
    lines.append((alert_bytes(e + timedelta(seconds=2), 110135, SM, "query: vault-backup.shadow.test IN A", alert_id="wrongrange"), "keep"))

    s, e, w = t("W3-003")
    # Control window containing an in-range shadowmatrix alert that carries ONLY the family
    # bindingId (as a late positive alert would after match_key_value). CONTRACT section 6:
    # a control is FP only on its own canonical value, so this must stay TN.
    lines.append((alert_bytes(e + timedelta(seconds=3), 110120, SM, "client query received",
                              extra={"data": {"shadowmatrix": {"binding": "bind-w3-dns-001"}}}, alert_id="ctrl-bid"), "keep"))
    lines.append((alert_bytes(e + timedelta(seconds=1), 110220, RECEIPT, "query: intranet-wiki.shadow.test IN A", alert_id="rc3a"), "keep"))

    s, e, w = t("W3-004")
    lines.append((alert_bytes(e + timedelta(seconds=1), 110220, RECEIPT, "query: intranet-wiki.shadow.test IN A", alert_id="rc3b"), "keep"))

    s, e, w = t("W4-WARMUP")
    lines.append((alert_bytes(e + timedelta(seconds=1), 110130, SM, f'File {CANONICAL["bind-w4-fim-001"]} modified', alert_id="wu4"), "keep"))
    s, e, w = t("W4-001")
    lines.append((alert_bytes(e + timedelta(seconds=1), 110130, SM, f'File {CANONICAL["bind-w4-fim-001"]} modified',
                              extra={"syscheck": {"path": CANONICAL["bind-w4-fim-001"], "event": "modified"}}, alert_id="a4"), "keep"))
    s, e, w = t("W4-002")
    lines.append((alert_bytes(e + timedelta(seconds=2), 110130, SM, f'File {CANONICAL["bind-w4-fim-001"]} modified', alert_id="a4b"), "keep"))
    s, e, w = t("W4-003")
    lines.append((alert_bytes(e + timedelta(seconds=1), 550, ["ossec", "syscheck", "syscheck_entry_modified"], f"File '{W4_CONTROL_PATH}' modified",
                              extra={"syscheck": {"path": W4_CONTROL_PATH}}, alert_id="generic"), "keep"))
    lines.append((alert_bytes(e + timedelta(seconds=1), 110230, RECEIPT, f"File '{W4_CONTROL_PATH}' modified", alert_id="rc4a"), "keep"))
    s, e, w = t("W4-004")
    lines.append((alert_bytes(e + timedelta(seconds=1), 110131, ["deception_parent"], f"File '{W4_CONTROL_PATH}' modified", alert_id="parent"), "keep"))
    lines.append((alert_bytes(e + timedelta(seconds=1), 110230, RECEIPT, f"File '{W4_CONTROL_PATH}' modified", alert_id="rc4b"), "keep"))
    lines.append((alert_bytes(e + timedelta(seconds=1), 110130, SM, f'File {CANONICAL["bind-w4-fim-001"]} modified', agent_name="cyberwarrior", agent_id="001", alert_id="cw2"), "cw"))

    # After-run alert (beyond last windowEnd + pad).
    last_w = trial_times(len(TRIAL_SPEC) - 1)[2]
    lines.append((alert_bytes(last_w + timedelta(seconds=30), 5501, ["pam"], "post-run noise", alert_id="post"), "oow"))
    # cyberwarrior alert completely outside the window (still counted as excluded-cyberwarrior).
    lines.append((alert_bytes(last_w + timedelta(hours=1), 550, ["syscheck"], "C:\\Users\\x\\file.txt", agent_name="cyberwarrior", agent_id="001", alert_id="cw3"), "cw"))

    all_lines = []
    for raw, tag in lines:
        all_lines.append(raw if raw.endswith(b"\n") else raw + b"\n")
    expected_kept = [raw + b"\n" for raw, tag in lines if tag == "keep"]
    counts = {
        "total": len(lines),
        "kept": sum(1 for _, tag in lines if tag == "keep"),
        "cw": sum(1 for _, tag in lines if tag == "cw"),
        "cw_in_window": 2,
        "oow": sum(1 for _, tag in lines if tag == "oow"),
        "garbage": 1,
        "blank": 1,
    }
    return {"all": all_lines, "expected_kept": expected_kept, "counts": counts}


def build_manifest() -> dict:
    return {
        "manifestVersion": "1.0.0", "planId": "wazuh-study-plan-01", "seed": 20260910,
        "alertWindowSeconds": WINDOW_S, "trialsPerClassPerFamily": 2,
        "families": [dict(family=k, **v) for k, v in FAMILIES.items()],
    }


def build_asset_manifest() -> dict:
    return {
        "planId": "wazuh-study-plan-01",
        "entries": [
            {"bindingId": bid, "canonicalValue": canon, "assetClass": "deception"}
            for bid, canon in CANONICAL.items()
        ],
    }


def write_fixtures(tmp: Path) -> dict:
    tmp = Path(tmp)
    trials_path = tmp / "trials.jsonl"
    with trials_path.open("w", encoding="utf-8", newline="\n") as fh:
        for rec in build_trials():
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    alerts = build_alert_lines()
    alerts_path = tmp / "alerts.json"
    with alerts_path.open("wb") as fh:
        for raw in alerts["all"]:
            fh.write(raw)
    manifest_path = tmp / "trial-manifest.json"
    manifest_path.write_text(json.dumps(build_manifest(), indent=2), encoding="utf-8")
    asset_path = tmp / "compiled-asset-manifest.json"
    asset_path.write_text(json.dumps(build_asset_manifest(), indent=2), encoding="utf-8")
    return {"trials": trials_path, "alerts": alerts_path, "manifest": manifest_path,
            "asset_manifest": asset_path, "alert_fixture": alerts}
