"""Runner tests: deterministic derived order for seed 20260910 and record shape.

The expected orders below were computed once with
``random.Random(f"20260910-{family}").shuffle(["positive"]*10 + ["control"]*10)``
under CPython 3.12 and are pinned here so any change to the derivation is caught.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import fixtures  # noqa: F401
import run_trials

P, C = "positive", "control"
EXPECTED_ORDER_SEED_20260910 = {
    "W1": [C, P, C, C, P, P, C, P, P, C, C, C, C, P, C, P, P, C, P, P],
    "W2": [P, P, P, P, C, P, C, P, P, C, C, C, P, C, P, C, C, C, P, C],
    "W3": [P, C, P, P, P, C, C, P, C, P, C, C, P, C, P, C, C, P, P, C],
    "W4": [C, P, C, P, C, C, P, C, P, C, P, P, P, P, P, C, C, C, C, P],
    "W5": [C, C, C, P, P, P, P, C, P, C, C, P, P, C, C, C, P, C, P, P],
}

FULL_MANIFEST = {
    "manifestVersion": "1.0.0", "planId": "wazuh-study-plan-01", "seed": 20260910,
    "alertWindowSeconds": 60, "trialsPerClassPerFamily": 10,
    "families": [
        {"family": "W1", "bindingId": "bind-w1-s3-001", "sensor": "localstack_proxy_json",
         "deception": {"value": "s3://shadowmatrix-finance-decoy/acquisition-plan.pdf", "command": "families/w1.sh positive"},
         "control": {"value": "s3://shadowmatrix-public-assets/readme.txt", "command": "families/w1.sh control"}},
        {"family": "W2", "bindingId": "bind-w2-pg-001", "sensor": "postgresql_jsonlog",
         "deception": {"value": "decoy_finance_ledger", "command": "families/w2.sh positive"},
         "control": {"value": "control_app_config", "command": "families/w2.sh control"}},
        {"family": "W3", "bindingId": "bind-w3-dns-001", "sensor": "bind9_querylog",
         "deception": {"value": "vault-backup.shadow.test", "command": "families/w3.sh positive"},
         "control": {"value": "intranet-wiki.shadow.test", "command": "families/w3.sh control"}},
        {"family": "W4", "bindingId": "bind-w4-fim-001", "sensor": "wazuh_fim",
         "deception": {"value": "/opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx", "command": "families/w4.sh positive"},
         "control": {"value": "/opt/shadowmatrix-wazuh-lab/fim/control-notes.txt", "command": "families/w4.sh control"}},
        {"family": "W5", "bindingId": "bind-w5-audit-001", "sensor": "linux_auditd",
         "deception": {"value": "/opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key", "command": "families/w5.sh positive"},
         "control": {"value": "/opt/shadowmatrix-wazuh-lab/audit/control-readme.txt", "command": "families/w5.sh control"}},
    ],
}

RUNNER = Path(run_trials.__file__)


class DerivedOrderTests(unittest.TestCase):
    def test_derive_order_matches_pinned_values(self):
        for fam, expected in EXPECTED_ORDER_SEED_20260910.items():
            with self.subTest(family=fam):
                self.assertEqual(run_trials.derive_order(20260910, fam, 10), expected)
                self.assertEqual(expected.count(P), 10)
                self.assertEqual(expected.count(C), 10)

    def test_seed_string_documented(self):
        self.assertEqual(run_trials.order_seed_string(20260910, "W1"), "20260910-W1")

    def test_dry_run_subprocess_is_deterministic_and_executes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "trial-manifest.json"
            manifest.write_text(json.dumps(FULL_MANIFEST), encoding="utf-8")
            out = Path(tmp) / "trials.jsonl"
            cmd = [sys.executable, str(RUNNER), "--manifest", str(manifest), "--run-id", "dry-1",
                   "--out", str(out), "--dry-run"]
            r1 = subprocess.run(cmd, capture_output=True, text=True, check=True)
            r2 = subprocess.run(cmd, capture_output=True, text=True, check=True)
            self.assertEqual(r1.stdout, r2.stdout)
            plan = json.loads(r1.stdout)
            self.assertTrue(plan["dryRun"])
            self.assertEqual(plan["seed"], 20260910)
            for fam, expected in EXPECTED_ORDER_SEED_20260910.items():
                self.assertEqual(plan["families"][fam]["order"], expected)
            self.assertEqual(len(plan["trials"]), 5 * 21)            # 20 + 1 warm-up per family
            self.assertEqual(plan["trials"][0]["trialId"], "W1-WARMUP")
            self.assertEqual(plan["trials"][0]["expectedClass"], "warmup")
            self.assertEqual(plan["trials"][1]["trialId"], "W1-001")
            self.assertEqual(plan["trials"][1]["expectedClass"], C)
            self.assertFalse(out.exists())                             # dry-run writes nothing

    def test_families_filter_keeps_manifest_order(self):
        fams = run_trials.select_families(FULL_MANIFEST, "W4,W1")
        self.assertEqual([f["family"] for f in fams], ["W1", "W4"])
        with self.assertRaises(SystemExit):
            run_trials.select_families(FULL_MANIFEST, "W9")

    def test_fmt_utc_millisecond_z(self):
        from datetime import datetime, timezone
        self.assertEqual(run_trials.fmt_utc(datetime(2026, 9, 10, 19, 0, 0, 7000, tzinfo=timezone.utc)), "2026-09-10T19:00:00.007Z")


def find_posix_bash() -> str | None:
    """On Windows, ``bash`` on PATH can be the WSL launcher, which cannot run a
    Windows-path script; prefer Git Bash there. On Linux (the sensor) plain bash."""
    if sys.platform == "win32":
        for cand in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if Path(cand).exists():
                return cand
        return None
    return shutil.which("bash")


BASH = find_posix_bash()


@unittest.skipUnless(BASH, "no POSIX bash available")
class ExecutionTests(unittest.TestCase):
    """Executes the runner against fake family scripts (no lab services)."""

    def test_records_have_contract_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            fam_dir = tmp_p / "families"
            fam_dir.mkdir()
            (fam_dir / "ok.sh").write_text('#!/usr/bin/env bash\necho "{\\"action\\":\\"test\\",\\"class\\":\\"$1\\"}"\n', encoding="utf-8", newline="\n")
            (fam_dir / "bad.sh").write_text('#!/usr/bin/env bash\necho boom >&2\nexit 3\n', encoding="utf-8", newline="\n")
            manifest = {
                "manifestVersion": "1.0.0", "planId": "wazuh-study-plan-01", "seed": 20260910,
                "alertWindowSeconds": 1, "trialsPerClassPerFamily": 1,
                "families": [
                    {"family": "W1", "bindingId": "bind-w1-s3-001",
                     "deception": {"value": "s3://shadowmatrix-finance-decoy/acquisition-plan.pdf", "command": "families/ok.sh positive"},
                     "control": {"value": "s3://shadowmatrix-public-assets/readme.txt", "command": "families/bad.sh control"}},
                ],
            }
            mpath = tmp_p / "trial-manifest.json"
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            out = tmp_p / "results" / "measured" / "run-x" / "trials.jsonl"
            rc = run_trials.main(["--manifest", str(mpath), "--run-id", "run-x", "--out", str(out),
                                  "--families-dir", str(tmp_p), "--no-sleep", "--shell", BASH])
            self.assertEqual(rc, 0)
            records = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(records), 3)  # warm-up + 1 positive + 1 control
            expected_keys = ["runId", "trialId", "family", "expectedClass", "bindingId", "assetValue", "action",
                             "command", "startedAtUtc", "endedAtUtc", "exitStatus", "stdoutSha256", "windowEndUtc"]
            for r in records:
                self.assertEqual(list(r.keys()), expected_keys)
                self.assertEqual(r["runId"], "run-x")
                self.assertRegex(r["startedAtUtc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
                self.assertRegex(r["windowEndUtc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
                self.assertEqual(len(r["stdoutSha256"]), 64)
                self.assertEqual(r["action"], "GetObject")
            self.assertEqual(records[0]["trialId"], "W1-WARMUP")
            self.assertEqual(records[0]["expectedClass"], "warmup")
            self.assertEqual(records[0]["exitStatus"], 0)
            by_class = {r["expectedClass"]: r for r in records[1:]}
            self.assertEqual(by_class["positive"]["exitStatus"], 0)
            self.assertEqual(by_class["control"]["exitStatus"], 3)
            # windowEnd = ended + alertWindowSeconds
            from datetime import datetime
            for r in records:
                ended = datetime.fromisoformat(r["endedAtUtc"])
                wend = datetime.fromisoformat(r["windowEndUtc"])
                self.assertEqual((wend - ended).total_seconds(), 1.0)
            rm = json.loads((out.parent / "run-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(rm["seed"], 20260910)
            self.assertEqual(rm["families"]["W1"]["order"], run_trials.derive_order(20260910, "W1", 1))
            self.assertIn("hostUname", rm)
            self.assertIn("pythonVersion", rm)
            self.assertIsNotNone(rm["endedAtUtc"])
            self.assertEqual(len(rm["trials"]), 3)
            self.assertIn("boom", rm["trials"][-1]["stderrTail"] + rm["trials"][1]["stderrTail"])
            # Refuses to overwrite measured data without --force.
            with self.assertRaises(SystemExit):
                run_trials.main(["--manifest", str(mpath), "--run-id", "run-x", "--out", str(out),
                                 "--families-dir", str(tmp_p), "--no-sleep", "--shell", BASH])


if __name__ == "__main__":
    unittest.main()
