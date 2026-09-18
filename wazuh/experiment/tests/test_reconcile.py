"""Reconciliation + indexer-export tests (no live Wazuh needed).

Run: python -m unittest discover -s wazuh-benchmark/experiment/tests -v
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fixtures  # noqa: F401  (sets sys.path)
import reconcile_indexer
import export_indexer_alerts


def z(ts):
    return ts


def make_scenario(tmp: Path, indexer_override=None):
    """Two W1 trials (one positive, one control) with manager + indexer docs."""
    t0 = "2026-09-10T19:00:00.000Z"
    t1 = "2026-09-10T19:00:00.000Z"
    trials = [
        {"runId": "unit", "trialId": "W1-001", "family": "W1", "expectedClass": "positive",
         "bindingId": "b1", "assetValue": "s3://d/x", "startedAtUtc": t0,
         "windowEndUtc": "2026-09-10T19:01:00.000Z", "exitStatus": 0},
        {"runId": "unit", "trialId": "W1-002", "family": "W1", "expectedClass": "control",
         "bindingId": "b1", "assetValue": "s3://c/y", "startedAtUtc": "2026-09-10T19:01:30.000Z",
         "windowEndUtc": "2026-09-10T19:02:30.000Z", "exitStatus": 0},
    ]
    manifest = {"families": [{"family": "W1", "bindingId": "b1", "sensor": "localstack_proxy_json",
                              "deception": {"value": "s3://d/x", "command": "c"},
                              "control": {"value": "s3://c/y", "command": "c"}}]}
    asset_manifest = {"entries": [{"bindingId": "b1", "canonicalValue": "/d/x"}]}
    manager = [
        {"id": "m1", "timestamp": "2026-09-10T19:00:10.000+0000", "rule": {"id": "110100", "groups": ["shadowmatrix", "deception_asset"]},
         "agent": {"id": "002", "name": "shadowmatrix-linux-sensor"}, "full_log": "GET /d/x 200"},
        {"id": "r1", "timestamp": "2026-09-10T19:01:40.000+0000", "rule": {"id": "110200", "groups": ["shadowmatrix_benchmark_control_receipt", "benchmark_instrumentation"]},
         "agent": {"id": "002", "name": "shadowmatrix-linux-sensor"}, "full_log": "GET /c/y 200"},
    ]
    indexer = manager if indexer_override is None else indexer_override

    def write_jsonl(path, rows):
        with path.open("w", encoding="utf-8", newline="\n") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")

    tp, ap = tmp / "trials.jsonl", tmp / "manager.jsonl"
    ip, mp, amp = tmp / "indexer.jsonl", tmp / "manifest.json", tmp / "asset.json"
    write_jsonl(tp, trials)
    write_jsonl(ap, manager)
    write_jsonl(ip, indexer)
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    amp.write_text(json.dumps(asset_manifest), encoding="utf-8")
    return tp, ap, ip, mp, amp


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.tmpd = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpd.name)

    def tearDown(self):
        self.tmpd.cleanup()

    def _run(self, indexer_override=None):
        tp, ap, ip, mp, amp = make_scenario(self.tmp, indexer_override)
        return reconcile_indexer.reconcile(tp, ap, ip, mp, amp, "unit")

    def test_full_match_passes(self):
        r = self._run()
        self.assertTrue(r["indexerCriterion"]["met"])
        self.assertEqual(r["perFamilyPositiveLinkage"]["W1"]["indexedLinked"], 1)
        self.assertEqual(r["missingManagerAlertsInIndexer"], [])
        self.assertEqual(r["indexedControlDeceptionAlerts"], [])

    def test_missing_indexed_positive_fails(self):
        # Drop the positive manager alert m1 from the indexer.
        tp, ap, ip, mp, amp = make_scenario(self.tmp)
        docs = [json.loads(l) for l in ip.read_text(encoding="utf-8").splitlines()]
        docs = [d for d in docs if d["id"] != "m1"]
        ip.write_text("".join(json.dumps(d) + "\n" for d in docs), encoding="utf-8")
        r = reconcile_indexer.reconcile(tp, ap, ip, mp, amp, "unit")
        self.assertFalse(r["indexerCriterion"]["met"])
        self.assertEqual(len(r["missingManagerAlertsInIndexer"]), 1)
        self.assertEqual(len(r["positiveLinkageProblems"]), 1)
        self.assertIn("W1", r["indexerCriterion"]["familiesWithoutFullIndexedPositiveLinkage"])

    def test_control_deception_indexed_is_a_violation(self):
        tp, ap, ip, mp, amp = make_scenario(self.tmp)
        docs = [json.loads(l) for l in ip.read_text(encoding="utf-8").splitlines()]
        docs.append({"id": "bad", "timestamp": "2026-09-10T19:01:45.000+0000",
                     "rule": {"id": "110100", "groups": ["shadowmatrix", "deception_asset"]},
                     "agent": {"id": "002", "name": "shadowmatrix-linux-sensor"}, "full_log": "GET /c/y 200"})
        ip.write_text("".join(json.dumps(d) + "\n" for d in docs), encoding="utf-8")
        r = reconcile_indexer.reconcile(tp, ap, ip, mp, amp, "unit")
        self.assertFalse(r["indexerCriterion"]["met"])
        self.assertEqual(len(r["indexedControlDeceptionAlerts"]), 1)

    def test_wrong_agent_id_is_a_positive_linkage_problem(self):
        tp, ap, ip, mp, amp = make_scenario(self.tmp)
        docs = [json.loads(l) for l in ip.read_text(encoding="utf-8").splitlines()]
        for d in docs:
            if d["id"] == "m1":
                d["agent"] = {"id": "001", "name": "cyberwarrior"}
        ip.write_text("".join(json.dumps(d) + "\n" for d in docs), encoding="utf-8")
        r = reconcile_indexer.reconcile(tp, ap, ip, mp, amp, "unit")
        self.assertFalse(r["indexerCriterion"]["met"])
        self.assertEqual(len(r["positiveLinkageProblems"]), 1)


class IndexerExportTests(unittest.TestCase):
    def test_agent_001_document_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            trials = tmp / "trials.jsonl"
            trials.write_text(json.dumps({"startedAtUtc": "2026-09-10T19:00:00.000Z",
                                          "windowEndUtc": "2026-09-10T19:01:00.000Z"}) + "\n", encoding="utf-8")
            fake = {"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [
                {"_index": "wazuh-alerts-4.x-2026.09.10", "_id": "x",
                 "_source": {"id": "x", "rule": {"id": "550"}, "agent": {"id": "001", "name": "cyberwarrior"}}}]},
                "aggregations": {"by_rule": {"buckets": []}}}
            with mock.patch.object(export_indexer_alerts, "http_json", return_value=fake):
                with self.assertRaises(SystemExit):
                    export_indexer_alerts.export("https://127.0.0.1:9200", "admin", "pw", trials, 5,
                                                 tmp / "out.jsonl", tmp / "report.json", "unit")


if __name__ == "__main__":
    unittest.main()
