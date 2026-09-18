"""summarize.py tests: success-criterion logic, null metrics, wording."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import fixtures  # noqa: F401
import export_alerts
import score_trials
import summarize


def trial(tid, fam, cls, outcome, latency=None, dup=0, exit_status=0, telemetry=None, receipt=None):
    if receipt is None:
        receipt = (cls == "control" and outcome == "TN")
    if telemetry is None:
        telemetry = (outcome == "TP") or (cls == "control" and receipt)
    return {"trialId": tid, "family": fam, "expectedClass": cls, "outcome": outcome,
            "matchedAlertCount": (dup + 1) if latency is not None else 0, "duplicateAlertCount": dup,
            "firstAlertLatencyMs": latency, "exitStatus": exit_status,
            "receiptEvidence": receipt, "telemetryReceived": telemetry,
            "linkedAlertLineIndexes": [], "receiptAlertLineIndexes": []}


def confusion(rows):
    c = {"TP": 0, "TN": 0, "FP": 0, "FN": 0, "UNVERIFIED": 0}
    for r in rows:
        c[r["outcome"]] += 1
    c["positives"] = c["TP"] + c["FN"]
    c["controls"] = c["TN"] + c["FP"] + c["UNVERIFIED"]
    c["trials"] = len(rows)
    c["completed"] = sum(1 for r in rows if r["exitStatus"] == 0)
    c["failed"] = len(rows) - c["completed"]
    c["interactionCompletionRate"] = c["completed"] / len(rows) if rows else None
    c["telemetryReceived"] = sum(1 for r in rows if r["telemetryReceived"])
    c["telemetryReceiptRate"] = c["telemetryReceived"] / len(rows) if rows else None
    c["deceptionAlertRate"] = c["TP"] / c["positives"] if c["positives"] else None
    c["controlReceipts"] = sum(1 for r in rows if r["expectedClass"] == "control" and r["receiptEvidence"])
    c["controlDeceptionAlerts"] = sum(1 for r in rows if r["expectedClass"] == "control" and r["matchedAlertCount"] > 0)
    c["duplicateAlertsTotal"] = sum(r["duplicateAlertCount"] for r in rows)
    return c


def recon(met=True):
    return {"indexerCriterion": {"met": met}, "countsPerRuleId": {}, "perFamilyPositiveLinkage": {},
            "missingManagerAlertsInIndexer": [], "unexpectedIndexerDocuments": [],
            "duplicateIndexerDocuments": [], "positiveLinkageProblems": [], "indexedControlDeceptionAlerts": []}


def scored_from(rows, warmups=()):
    fams = sorted({r["family"] for r in rows})
    return {"runId": "unit", "inputs": {"trials": {"parseErrors": 0}, "alerts": {"parseErrors": 0}},
            "trials": rows, "warmupTrials": list(warmups),
            "perFamily": {f: confusion([r for r in rows if r["family"] == f]) for f in fams},
            "overall": confusion(rows), "canonicalMismatches": [], "alertsIgnoredCyberwarrior": 0,
            "unattributedShadowmatrixAlerts": [], "unattributedReceiptAlerts": []}


class SuccessCriterionTests(unittest.TestCase):
    def test_all_positive_tp_and_zero_fp_is_met(self):
        rows = [trial("W1-001", "W1", "positive", "TP", 1200), trial("W1-002", "W1", "positive", "TP", 1800, dup=1),
                trial("W1-003", "W1", "control", "TN"), trial("W1-004", "W1", "control", "TN")]
        s = summarize.build_summary(scored_from(rows), None, None, None, None, recon(True))
        self.assertTrue(s["predeclaredSuccessCriterion"]["met"])
        self.assertEqual(s["overall"]["precision"], 1.0)
        self.assertEqual(s["overall"]["recall"], 1.0)
        self.assertEqual(s["perFamily"]["W1"]["latency"]["minMs"], 1200)
        self.assertEqual(s["perFamily"]["W1"]["latency"]["maxMs"], 1800)
        self.assertEqual(s["perFamily"]["W1"]["duplicateAlertsTotal"], 1)
        self.assertIn("predeclared success criterion met: yes", summarize.render_md(s))

    def test_indexer_layer_is_required_for_the_criterion(self):
        rows = [trial("W1-001", "W1", "positive", "TP", 1000), trial("W1-003", "W1", "control", "TN")]
        self.assertFalse(summarize.build_summary(scored_from(rows), None, None, None, None)["predeclaredSuccessCriterion"]["met"])
        self.assertTrue(summarize.build_summary(scored_from(rows), None, None, None, None, recon(True))["predeclaredSuccessCriterion"]["met"])
        self.assertFalse(summarize.build_summary(scored_from(rows), None, None, None, None, recon(False))["predeclaredSuccessCriterion"]["met"])

    def test_control_without_receipt_fails_receipt_layer(self):
        rows = [trial("W1-001", "W1", "positive", "TP", 1000), trial("W1-003", "W1", "control", "UNVERIFIED", receipt=False)]
        s = summarize.build_summary(scored_from(rows), None, None, None, None, recon(True))
        self.assertFalse(s["predeclaredSuccessCriterion"]["met"])
        self.assertFalse(s["predeclaredSuccessCriterion"]["receiptCriterionMet"])

    def test_one_fn_fails_criterion(self):
        rows = [trial("W1-001", "W1", "positive", "TP", 1000), trial("W1-002", "W1", "positive", "FN"),
                trial("W1-003", "W1", "control", "TN")]
        s = summarize.build_summary(scored_from(rows), None, None, None, None)
        self.assertFalse(s["predeclaredSuccessCriterion"]["met"])
        self.assertAlmostEqual(s["overall"]["recall"], 0.5)
        self.assertIn("predeclared success criterion met: no", summarize.render_md(s))

    def test_one_fp_fails_criterion(self):
        rows = [trial("W1-001", "W1", "positive", "TP", 1000), trial("W1-003", "W1", "control", "FP", 900)]
        s = summarize.build_summary(scored_from(rows), None, None, None, None)
        self.assertFalse(s["predeclaredSuccessCriterion"]["met"])
        self.assertAlmostEqual(s["overall"]["precision"], 0.5)

    def test_zero_positives_is_not_met_and_metrics_null(self):
        rows = [trial("W1-003", "W1", "control", "TN"), trial("W1-004", "W1", "control", "TN")]
        s = summarize.build_summary(scored_from(rows), None, None, None, None)
        self.assertFalse(s["predeclaredSuccessCriterion"]["met"])
        self.assertIsNone(s["overall"]["precision"])
        self.assertIsNone(s["overall"]["recall"])
        self.assertIsNone(s["overall"]["latency"]["medianMs"])
        md = summarize.render_md(s)
        self.assertIn("null (undefined)", md)

    def test_claim_boundary_verbatim_and_no_effectiveness_wording(self):
        rows = [trial("W1-001", "W1", "positive", "TP", 1000), trial("W1-003", "W1", "control", "TN")]
        s = summarize.build_summary(scored_from(rows), None, None, None, None)
        md = summarize.render_md(s)
        design = Path(__file__).resolve().parents[3] / "WAZUH_PLANNER_EXPERIMENT_DESIGN.md"
        if design.exists():
            self.assertIn(summarize.CLAIM_BOUNDARY, design.read_text(encoding="utf-8"))
        self.assertIn(summarize.CLAIM_BOUNDARY, md)
        self.assertIn(summarize.SMALL_SAMPLE_STATEMENT, md)
        self.assertNotIn("effective against", md.lower())
        self.assertNotIn("proves", md.lower())

    def test_failures_and_timing_sources(self):
        rows = [trial("W1-001", "W1", "positive", "TP", 1000), trial("W1-003", "W1", "control", "TN", exit_status=124)]
        export_report = {"counts": {"parseErrors": 2}, "filter": {}, "outputSha256": "abc", "indexerCheck": "not implemented"}
        s = summarize.build_summary(scored_from(rows), export_report, {"host": "x"},
                                    {"compileDurationMs": 42}, {"durationSeconds": 1.5, "ok": False})
        kinds = [f["kind"] for f in s["failures"]]
        self.assertIn("interaction", kinds)
        self.assertIn("ingestion", kinds)
        self.assertIn("configuration", kinds)
        self.assertEqual(s["timing"]["planCompileMs"], 42)
        self.assertEqual(s["timing"]["rulesetDeployMs"], 1500.0)
        self.assertEqual(s["overall"]["failed"], 1)
        self.assertTrue(s["environmentRecorded"])

    def test_real_adapter_compile_report_shape_yields_compile_time(self):
        # The adapter writes compileWallClockSeconds (adapter/compile_plan_to_wazuh.py); summarize must read it.
        shape = {"adapter": "compile-plan-to-wazuh", "adapterVersion": "1.0.0", "compileWallClockSeconds": 0.066292,
                 "compiledAtUtc": "2026-09-10T20:01:39Z", "counts": {"bindings": 5}}
        ms, key = summarize.find_duration_ms(shape)
        self.assertEqual(key, "compileWallClockSeconds")
        self.assertAlmostEqual(ms, 66.292)
        real = Path(__file__).resolve().parents[2] / "config" / "compile-report.json"
        if real.exists():
            ms, key = summarize.find_duration_ms(json.loads(real.read_text(encoding="utf-8")))
            self.assertIsNotNone(ms, "real config/compile-report.json must yield a compile time")
            self.assertEqual(key, "compileWallClockSeconds")

    def test_deploy_report_directory_from_deploy_ruleset_sh(self):
        # deploy-ruleset.sh writes deploy-report-<UTC>/timing.txt (deploySeconds=, restartSeconds=) + logtest-results.tsv.
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "deploy-report-20260910T190000Z"
            d.mkdir()
            (d / "timing.txt").write_text("restartSeconds=12.34\ndeploySeconds=45.67\n", encoding="utf-8")
            (d / "logtest-results.tsv").write_text("W1-pos\t110100-110109\tnull\t110100\tPASS\nW1-ctl\tnull\t110100-110149\tnone\tPASS\n", encoding="utf-8")
            rep = summarize.load_deploy_report(str(d))
            ms, key = summarize.find_duration_ms(rep)
            self.assertEqual((ms, key), (45670.0, "deploySeconds"))
            self.assertEqual(summarize.find_restart_ms(rep), 12340.0)
            self.assertTrue(rep["logtestPassed"])
            rows = [trial("W1-001", "W1", "positive", "TP", 1000), trial("W1-003", "W1", "control", "TN")]
            s = summarize.build_summary(scored_from(rows), None, None, {"compileWallClockSeconds": 0.05}, rep)
            self.assertAlmostEqual(s["timing"]["planCompileMs"], 50.0)
            self.assertEqual(s["timing"]["rulesetDeployMs"], 45670.0)
            self.assertEqual(s["timing"]["managerRestartMs"], 12340.0)
            self.assertEqual([f for f in s["failures"] if f["kind"] == "configuration"], [])
            md = summarize.render_md(s)
            self.assertIn("Plan compilation: 50 ms", md)
            self.assertIn("CDB/rule deployment: 45670 ms", md)
            # timing.txt given directly also works; a FAIL verdict becomes a configuration failure.
            (d / "logtest-results.tsv").write_text("W1-pos\t110100-110109\tnull\tnone\tFAIL(expected 110100-110109, fired none)\n", encoding="utf-8")
            rep2 = summarize.load_deploy_report(str(d / "timing.txt"))
            self.assertEqual(summarize.find_duration_ms(rep2)[0], 45670.0)
            self.assertFalse(rep2["logtestPassed"])
            s2 = summarize.build_summary(scored_from(rows), None, None, None, rep2)
            self.assertTrue(any("logtest" in f["detail"] for f in s2["failures"] if f["kind"] == "configuration"))

    def test_explicit_missing_input_path_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "config" / "cdb" / "compile-report.json")
            with self.assertRaises(SystemExit):
                summarize.load_json(missing)
            with self.assertRaises(SystemExit):
                summarize.load_deploy_report(missing)
            self.assertIsNone(summarize.load_json(None))
            self.assertIsNone(summarize.load_deploy_report(None))
            rows = [trial("W1-001", "W1", "positive", "TP", 1000)]
            scored = Path(tmp) / "scored.json"
            scored.write_text(json.dumps(scored_from(rows)), encoding="utf-8")
            with self.assertRaises(SystemExit):
                summarize.main(["--scored", str(scored), "--compile-report", missing,
                                "--out-json", str(Path(tmp) / "s.json"), "--out-md", str(Path(tmp) / "s.md")])

    def test_end_to_end_on_fixtures(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = fixtures.write_fixtures(Path(tmp))
            raw = Path(tmp) / "raw-alerts.jsonl"
            export_alerts.export(paths["alerts"], paths["trials"], 5, raw, Path(tmp) / "export-report.json")
            scored = Path(tmp) / "scored.json"
            score_trials.main(["--trials", str(paths["trials"]), "--alerts", str(raw), "--manifest", str(paths["manifest"]),
                               "--asset-manifest", str(paths["asset_manifest"]), "--out", str(scored)])
            summarize.main(["--scored", str(scored), "--export-report", str(Path(tmp) / "export-report.json"),
                            "--out-json", str(Path(tmp) / "summary.json"), "--out-md", str(Path(tmp) / "summary.md")])
            s = json.loads((Path(tmp) / "summary.json").read_text(encoding="utf-8"))
            md = (Path(tmp) / "summary.md").read_text(encoding="utf-8")
            self.assertFalse(s["predeclaredSuccessCriterion"]["met"])   # fixtures contain FN and FP by design
            self.assertEqual(s["overall"]["TP"], 4)
            self.assertEqual(s["overall"]["FP"], 1)
            self.assertEqual(s["overall"]["FN"], 2)
            self.assertEqual(s["export"]["counts"]["excludedCyberwarrior"], 3)
            self.assertIn("| W1 |", md)
            self.assertIn("predeclared success criterion met: no", md)


if __name__ == "__main__":
    unittest.main()
