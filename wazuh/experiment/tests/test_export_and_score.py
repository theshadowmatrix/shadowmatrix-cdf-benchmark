"""Exporter + scorer tests on synthetic fixtures (no Wazuh needed).

Run: python -m unittest discover -s wazuh-benchmark/experiment/tests -v
"""
from __future__ import annotations

import gzip
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import fixtures  # noqa: F401  (sets sys.path for experiment/ and interactions/)
import export_alerts
import score_trials


class ExporterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = fixtures.write_fixtures(Path(self.tmp.name))
        self.out = Path(self.tmp.name) / "raw-alerts.jsonl"
        self.report_path = Path(self.tmp.name) / "export-report.json"
        self.report = export_alerts.export(self.paths["alerts"], self.paths["trials"], 5, self.out, self.report_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_verbatim_line_preservation(self):
        expected = b"".join(self.paths["alert_fixture"]["expected_kept"])
        self.assertEqual(self.out.read_bytes(), expected)
        # Every kept line is byte-identical to a source line (irregular spacing intact).
        src_lines = set(self.paths["alert_fixture"]["all"])
        for line in self.out.read_bytes().splitlines(keepends=True):
            self.assertIn(line, src_lines)
            self.assertIn(b",  ", line)  # the deliberate odd separator survived

    def test_counts_and_cyberwarrior_exclusion(self):
        c = self.report["counts"]
        fx = self.paths["alert_fixture"]["counts"]
        self.assertEqual(c["totalLinesScanned"], fx["total"])
        self.assertEqual(c["kept"], fx["kept"])
        self.assertEqual(c["excludedCyberwarrior"], fx["cw"])
        self.assertEqual(c["excludedCyberwarriorInWindow"], fx["cw_in_window"])
        self.assertEqual(c["excludedOutOfWindow"], fx["oow"])
        self.assertEqual(c["parseErrors"], fx["garbage"])
        self.assertEqual(c["blankLines"], fx["blank"])
        for line in self.out.read_bytes().splitlines():
            obj = json.loads(line)
            self.assertNotEqual(obj["agent"]["name"], "cyberwarrior")
            self.assertNotEqual(obj["agent"]["id"], "001")

    def test_report_bounds_and_hash(self):
        f = self.report["filter"]
        trials = fixtures.build_trials()
        self.assertEqual(f["trialsMinStartedAtUtc"], trials[0]["startedAtUtc"])
        self.assertEqual(f["trialsMaxWindowEndUtc"], trials[-1]["windowEndUtc"])
        self.assertEqual(f["padSeconds"], 5)
        self.assertEqual(f["lowerBoundUtc"], "2026-09-10T18:59:55.000Z")
        self.assertEqual(self.report["outputSha256"], hashlib.sha256(self.out.read_bytes()).hexdigest())
        self.assertTrue(self.report_path.exists())
        self.assertEqual(self.report["indexerCheck"], "separate tools: export_indexer_alerts.py + reconcile_indexer.py")

    def test_single_file_coverage_ok_and_inputs_recorded(self):
        cov = self.report["coverage"]
        self.assertTrue(cov["coversRunStart"])              # fixture has a pre-run alert dated before the lower bound
        self.assertTrue(cov["ok"])
        self.assertEqual(len(self.report["alertsInputs"]), 1)
        self.assertEqual(self.report["alertsPaths"], [str(self.paths["alerts"])])
        self.assertEqual(self.report["alertsInputs"][0]["sha256"], hashlib.sha256(self.paths["alerts"].read_bytes()).hexdigest())
        self.assertEqual(self.report["counts"]["excludedBeforeWindow"], 1)
        self.assertEqual(self.report["counts"]["excludedAfterWindow"], 1)

    def test_rotated_split_files_concatenate_verbatim(self):
        # Simulate Wazuh's 00:00 UTC rotation: the first part lands in a .gz rotated file, the rest in alerts.json.
        all_lines = self.paths["alert_fixture"]["all"]
        split = len(all_lines) // 2
        rotated = Path(self.tmp.name) / "ossec-alerts-10.json.gz"
        live = Path(self.tmp.name) / "alerts-live.json"
        with gzip.open(rotated, "wb") as fh:
            fh.write(b"".join(all_lines[:split]))
        live.write_bytes(b"".join(all_lines[split:]))
        out2 = Path(self.tmp.name) / "raw2.jsonl"
        rep2 = Path(self.tmp.name) / "report2.json"
        r = export_alerts.export([rotated, live], self.paths["trials"], 5, out2, rep2)
        self.assertEqual(out2.read_bytes(), self.out.read_bytes())      # identical to the single-file export
        self.assertEqual(r["outputSha256"], self.report["outputSha256"])
        self.assertEqual(r["counts"], self.report["counts"])
        self.assertEqual(r["alertsSha256"], self.report["alertsSha256"])  # combined content hash unchanged
        self.assertEqual([i["path"] for i in r["alertsInputs"]], [str(rotated), str(live)])
        self.assertTrue(r["alertsInputs"][0]["compressed"])
        self.assertTrue(r["coverage"]["coversRunStart"])
        # CLI form: --alerts repeated.
        out3 = Path(self.tmp.name) / "raw3.jsonl"
        rep3 = Path(self.tmp.name) / "report3.json"
        export_alerts.main(["--alerts", str(rotated), "--alerts", str(live), "--trials", str(self.paths["trials"]),
                            "--run-id", "unit-run", "--out", str(out3), "--report", str(rep3)])
        self.assertEqual(out3.read_bytes(), self.out.read_bytes())
        self.assertEqual(json.loads(rep3.read_text(encoding="utf-8"))["runId"], "unit-run")

    def test_coverage_gap_fails_after_writing_report(self):
        # Only the post-rotation half is given: no alert at or before the lower bound -> exit 3, report still written.
        all_lines = self.paths["alert_fixture"]["all"]
        live = Path(self.tmp.name) / "alerts-after-rotation.json"
        live.write_bytes(b"".join(all_lines[1:]))       # drop the pre-run alert
        out2 = Path(self.tmp.name) / "raw-gap.jsonl"
        rep2 = Path(self.tmp.name) / "report-gap.json"
        with self.assertRaises(SystemExit) as cm:
            export_alerts.export([live], self.paths["trials"], 5, out2, rep2)
        self.assertEqual(cm.exception.code, export_alerts.EXIT_COVERAGE_GAP)
        rep = json.loads(rep2.read_text(encoding="utf-8"))
        self.assertFalse(rep["coverage"]["coversRunStart"])
        self.assertFalse(rep["coverage"]["ok"])
        self.assertIn("00:00 UTC", rep["coverage"]["rotationNote"])
        # Explicit override records the decision.
        r = export_alerts.export([live], self.paths["trials"], 5, out2, rep2, allow_coverage_gap=True)
        self.assertTrue(r["coverage"]["allowCoverageGap"])
        self.assertFalse(r["coverage"]["ok"])


class ScorerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.paths = fixtures.write_fixtures(Path(cls.tmp.name))
        raw = Path(cls.tmp.name) / "raw-alerts.jsonl"
        export_alerts.export(cls.paths["alerts"], cls.paths["trials"], 5, raw, Path(cls.tmp.name) / "export-report.json")
        cls.scored_path = Path(cls.tmp.name) / "scored.json"
        score_trials.main(["--trials", str(cls.paths["trials"]), "--alerts", str(raw),
                           "--manifest", str(cls.paths["manifest"]), "--asset-manifest", str(cls.paths["asset_manifest"]),
                           "--out", str(cls.scored_path)])
        cls.scored = json.loads(cls.scored_path.read_text(encoding="utf-8"))
        cls.by_id = {t["trialId"]: t for t in cls.scored["trials"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def outcome(self, tid):
        return self.by_id[tid]["outcome"]

    def test_expected_outcomes(self):
        expected = {
            "W1-001": "TP", "W1-002": "FN", "W1-003": "TN", "W1-004": "FP",
            "W3-001": "TP", "W3-002": "FN", "W3-003": "TN", "W3-004": "TN",
            "W4-001": "TP", "W4-002": "TP", "W4-003": "TN", "W4-004": "TN",
        }
        self.assertEqual({k: self.outcome(k) for k in expected}, expected)

    def test_duplicate_and_out_of_window_alerts(self):
        t = self.by_id["W1-001"]
        self.assertEqual(t["matchedAlertCount"], 2)          # a1 + a1dup; a1late (after windowEnd) and cw1 excluded
        self.assertEqual(t["duplicateAlertCount"], 1)
        self.assertEqual(t["linkedAlertIds"], ["a1", "a1dup"])
        self.assertEqual(t["firstAlertLatencyMs"], 3500)     # start -> ended +2 s -> alert +1.5 s
        self.assertEqual(t["linkedRuleIds"], [110100])

    def test_binding_id_in_nested_field_links(self):
        t = self.by_id["W3-001"]
        self.assertEqual(t["outcome"], "TP")
        self.assertEqual(t["linkedAlertIds"], ["a3"])

    def test_rule_outside_family_range_does_not_link(self):
        t = self.by_id["W3-002"]
        self.assertEqual(t["outcome"], "FN")
        self.assertEqual(t["matchedAlertCount"], 0)
        self.assertFalse(t["telemetryReceived"])

    def test_generic_fim_alert_on_control_is_tn(self):
        t = self.by_id["W4-003"]
        self.assertEqual(t["outcome"], "TN")
        self.assertTrue(t["receiptEvidence"])                # benchmark receipt evidence
        self.assertFalse(t["linkedRuleIds"])                 # rule 550 is outside the W4 deception range

    def test_telemetry_receipt_separate_from_tp_fp(self):
        t = self.by_id["W4-004"]
        self.assertEqual(t["outcome"], "TN")
        self.assertTrue(t["telemetryReceived"])              # via the control-receipt rule
        w4 = self.scored["perFamily"]["W4"]
        self.assertEqual(w4["telemetryReceived"], 4)         # W4-001/002 deception + W4-003/004 receipts
        self.assertAlmostEqual(w4["telemetryReceiptRate"], 1.0)

    def test_cyberwarrior_ignored_even_if_present(self):
        # Feed the scorer the UNFILTERED alerts.json to prove the scorer itself ignores cyberwarrior.
        trials, _ = score_trials.load_jsonl(self.paths["trials"])
        alerts, errors = score_trials.load_jsonl(self.paths["alerts"])
        self.assertEqual(errors, 1)
        manifest = json.loads(self.paths["manifest"].read_text(encoding="utf-8"))
        res = score_trials.score(trials, alerts, manifest, score_trials.load_asset_manifest(self.paths["asset_manifest"]))
        self.assertEqual(res["alertsIgnoredCyberwarrior"], 3)
        by = {t["trialId"]: t for t in res["trials"]}
        self.assertEqual(by["W1-001"]["matchedAlertCount"], 2)   # cw1 in window with matching value is NOT linked
        self.assertEqual(by["W4-004"]["outcome"], "TN")         # cw2 does not turn the control into FP

    def test_warmups_reported_separately(self):
        ids = {t["trialId"] for t in self.scored["warmupTrials"]}
        self.assertEqual(ids, {"W1-WARMUP", "W3-WARMUP", "W4-WARMUP"})
        self.assertNotIn("W1-WARMUP", self.by_id)
        o = self.scored["overall"]
        self.assertEqual((o["TP"], o["TN"], o["FP"], o["FN"]), (4, 5, 1, 2))
        self.assertEqual(o["trials"], 12)
        self.assertEqual(o["positives"], 6)
        self.assertEqual(o["controls"], 6)

    def test_unattributed_alerts_listed(self):
        ids = {u["lineIndex"] for u in self.scored["unattributedShadowmatrixAlerts"]}
        # a1late (outside W1-001 window, between trials), wrongrange (W3-002) and ctrl-bid (bindingId-only
        # alert in the W3-003 control window) are shadowmatrix-group but unlinked.
        self.assertEqual(len(ids), 3)

    def test_binding_id_only_alert_in_control_window_is_tn(self):
        # CONTRACT section 6: a control trial is FP only if the linkage holds for the CONTROL's canonical
        # value; the family bindingId is not a needle for controls.
        t = self.by_id["W3-003"]
        self.assertEqual(t["outcome"], "TN")
        self.assertEqual(t["matchNeedles"], ["intranet-wiki.shadow.test"])
        self.assertTrue(t["receiptEvidence"])                # receipt rule 110220 fired for the control
        self.assertIn("bind-w3-dns-001", self.by_id["W3-001"]["matchNeedles"])   # positives still use the bindingId

    def test_control_without_receipt_is_unverified(self):
        # A control with no deception alert and no receipt evidence is not a confirmed TN.
        manifest = {"families": [{"family": "W1", "bindingId": "b", "sensor": "localstack_proxy_json",
                                  "deception": {"value": "s3://d/x", "command": "c"}, "control": {"value": "s3://c/y", "command": "c"}}]}
        trials = [{"trialId": "W1-001", "family": "W1", "expectedClass": "control", "bindingId": "b",
                   "assetValue": "s3://c/y", "startedAtUtc": "2026-09-10T19:00:00.000Z",
                   "windowEndUtc": "2026-09-10T19:01:00.000Z", "exitStatus": 0}]
        res = score_trials.score(trials, [], manifest, {})
        self.assertEqual(res["trials"][0]["outcome"], "UNVERIFIED")
        self.assertEqual(res["overall"]["UNVERIFIED"], 1)

    def test_receipt_alert_is_never_a_deception_fp(self):
        # A receipt alert in a control window must not be scored as a deception FP.
        manifest = {"families": [{"family": "W1", "bindingId": "b", "sensor": "localstack_proxy_json",
                                  "deception": {"value": "s3://d/x", "command": "c"}, "control": {"value": "s3://c/y", "command": "c"}}]}
        trials = [{"trialId": "W1-001", "family": "W1", "expectedClass": "control", "bindingId": "b",
                   "assetValue": "s3://c/y", "startedAtUtc": "2026-09-10T19:00:00.000Z",
                   "windowEndUtc": "2026-09-10T19:01:00.000Z", "exitStatus": 0}]
        alert = {"timestamp": "2026-09-10T19:00:10.000+0000", "id": "r1",
                 "rule": {"id": "110200", "groups": ["shadowmatrix_benchmark_control_receipt", "benchmark_instrumentation"]},
                 "agent": {"id": "002", "name": "shadowmatrix-linux-sensor"}, "full_log": "/shadowmatrix-public-assets/readme.txt"}
        res = score_trials.score(trials, [alert], manifest, {})
        self.assertEqual(res["trials"][0]["outcome"], "TN")
        self.assertEqual(res["overall"]["FP"], 0)

    def test_missing_explicit_asset_manifest_is_an_error(self):
        with self.assertRaises(SystemExit):
            score_trials.load_asset_manifest(Path(self.tmp.name) / "does-not-exist.json")
        self.assertEqual(score_trials.load_asset_manifest(None), {})

    def test_canonicalization_rules(self):
        c = score_trials.canonicalize
        self.assertEqual(c("cloud_resource", "s3://ShadowMatrix-Finance-Decoy/Acquisition-Plan.pdf?x=1"), "/shadowmatrix-finance-decoy/Acquisition-Plan.pdf")
        self.assertEqual(c("hostname", "Vault-Backup.Shadow.Test."), "vault-backup.shadow.test")
        self.assertEqual(c("file_path", "/opt/x/Y"), "/opt/x/Y")
        self.assertEqual(c("database_name", "decoy_finance_ledger"), "decoy_finance_ledger")
        with self.assertRaises(ValueError):
            c("ip_address", "999.1.1.1")
        self.assertEqual(self.scored["canonicalMismatches"], [])

    def test_rule_ranges_match_contract(self):
        self.assertEqual(score_trials.RULE_RANGES, {
            "W1": (110100, 110109), "W2": (110110, 110119), "W3": (110120, 110129),
            "W4": (110130, 110139), "W5": (110140, 110149)})


if __name__ == "__main__":
    unittest.main()
