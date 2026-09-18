"""Unit tests for compile_plan_to_wazuh (python -m unittest discover -s adapter/tests -v)."""
from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ADAPTER_DIR = os.path.dirname(HERE)
BENCH_DIR = os.path.dirname(ADAPTER_DIR)
sys.path.insert(0, ADAPTER_DIR)

import compile_plan_to_wazuh as cptw  # noqa: E402

FIXTURE_PLAN = os.path.join(HERE, "fixtures", "minimal-plan.fixture.json")
MANIFEST = os.path.join(BENCH_DIR, "inputs", "trial-manifest.json")
PROFILE = os.path.join(ADAPTER_DIR, "calibration-profile.json")
PLAN_SCHEMA = os.path.join(BENCH_DIR, "schemas", "minimal-plan-wazuh-v1.schema.json")
MANIFEST_SCHEMA = os.path.join(BENCH_DIR, "schemas", "trial-manifest-v1.schema.json")


def _load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


class TempDirMixin:
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cptw-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def dump(self, name, obj):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        return path

    def compile(self, plan=None, manifest=None, profile=None, out=None):
        plan_path = self.dump("plan.json", plan) if plan is not None else FIXTURE_PLAN
        manifest_path = self.dump("manifest.json", manifest) if manifest is not None else MANIFEST
        profile_path = self.dump("profile.json", profile) if profile is not None else PROFILE
        out = out or os.path.join(self.tmp, "out")
        return cptw.compile_all(plan_path, manifest_path, profile_path, out), out

    def assert_rejected(self, fragment, **kw):
        with self.assertRaises(cptw.CompileError) as cm:
            self.compile(**kw)
        joined = "\n".join(cm.exception.errors)
        self.assertIn(fragment, joined, msg=f"expected {fragment!r} in errors:\n{joined}")
        return cm.exception


def first_binding(plan):
    return plan["techniques"][0]["monitoringBindings"][0]


# ----------------------------------------------------------------------------------
class TestCanonicalization(unittest.TestCase):
    def test_cloud_resource_path_style(self):
        self.assertEqual(
            cptw.canonicalize_cloud_resource("s3://shadowmatrix-finance-decoy/acquisition-plan.pdf"),
            "/shadowmatrix-finance-decoy/acquisition-plan.pdf",
        )

    def test_cloud_resource_lowercases_bucket_keeps_key_case_and_strips_query(self):
        self.assertEqual(cptw.canonicalize_cloud_resource("s3://MyBucket/Dir/File.PDF?versionId=1"), "/mybucket/Dir/File.PDF")

    def test_cloud_resource_rejects_non_s3_and_missing_key(self):
        for bad in ("https://bucket/key", "s3://bucketonly", "s3:///key", "s3://bucket/", ""):
            with self.assertRaises(cptw.CompileError):
                cptw.canonicalize_cloud_resource(bad)

    def test_hostname_lowercase_no_trailing_dot(self):
        self.assertEqual(cptw.canonicalize_hostname("Vault-Backup.Shadow.TEST."), "vault-backup.shadow.test")
        self.assertEqual(cptw.canonicalize_hostname("vault-backup.shadow.test"), "vault-backup.shadow.test")

    def test_database_and_file_path_and_url_verbatim(self):
        self.assertEqual(cptw.canonicalize_database_name("Decoy_Finance"), "Decoy_Finance")
        self.assertEqual(cptw.canonicalize_file_path("/opt/shadowmatrix-wazuh-lab/fim/X.xlsx"), "/opt/shadowmatrix-wazuh-lab/fim/X.xlsx")
        self.assertEqual(cptw.canonicalize_url("HTTP://Example/Path"), "HTTP://Example/Path")

    def test_ip_address_validation(self):
        self.assertEqual(cptw.canonicalize_ip_address("192.168.56.24"), "192.168.56.24")
        self.assertEqual(cptw.canonicalize_ip_address("2001:db8::1"), "2001:db8::1")
        for bad in ("999.1.1.1", "192.168.56", "not-an-ip", "2001:db8::zz"):
            with self.assertRaises(cptw.CompileError):
                cptw.canonicalize_ip_address(bad)

    def test_dispatch_unknown_type(self):
        with self.assertRaises(cptw.CompileError):
            cptw.canonicalize("registry_key", "HKLM\\x")

    def test_canonicalizers_are_pure(self):
        v = "s3://Bucket/key"
        self.assertEqual(cptw.canonicalize("cloud_resource", v), cptw.canonicalize("cloud_resource", v))
        self.assertEqual(v, "s3://Bucket/key")

    def test_lab_path_predicate(self):
        self.assertTrue(cptw.is_lab_file_path("/opt/shadowmatrix-wazuh-lab/fim/a.txt"))
        for bad in ("/etc/passwd", "/opt/shadowmatrix-wazuh-lab", "/opt/shadowmatrix-wazuh-lab/",
                    "/opt/shadowmatrix-wazuh-lab/../etc/passwd", "/opt/shadowmatrix-wazuh-lab/fim/./a",
                    "/opt/shadowmatrix-wazuh-lab//fim/a", "/opt/shadowmatrix-wazuh-labX/a", "opt/shadowmatrix-wazuh-lab/a"):
            self.assertFalse(cptw.is_lab_file_path(bad), bad)


# ----------------------------------------------------------------------------------
class TestSchemaValidator(unittest.TestCase):
    def setUp(self):
        self.plan_schema = _load(PLAN_SCHEMA)
        self.manifest_schema = _load(MANIFEST_SCHEMA)
        self.plan = _load(FIXTURE_PLAN)
        self.manifest = _load(MANIFEST)

    def test_fixture_and_manifest_validate(self):
        self.assertEqual(cptw.validate_against_schema(self.plan, self.plan_schema), [])
        self.assertEqual(cptw.validate_against_schema(self.manifest, self.manifest_schema), [])

    def test_additional_property_rejected_at_every_level(self):
        p = copy.deepcopy(self.plan)
        p["extra"] = 1
        p["planMetadata"]["extra"] = 1
        p["techniques"][0]["extra"] = 1
        first_binding(p)["extra"] = 1
        errs = cptw.validate_against_schema(p, self.plan_schema)
        self.assertEqual(len([e for e in errs if "additional property" in e]), 4)

    def test_required_missing(self):
        p = copy.deepcopy(self.plan)
        del first_binding(p)["actions"]
        self.assertTrue(any("missing required property 'actions'" in e for e in cptw.validate_against_schema(p, self.plan_schema)))

    def test_const_enum_pattern_bounds(self):
        p = copy.deepcopy(self.plan)
        p["framework"] = "Other"
        p["planMetadata"]["environment"] = "moon"
        p["techniques"][0]["id"] = "T1234"
        first_binding(p)["alertLevel"] = 15
        first_binding(p)["actions"] = []
        p["generatedAt"] = "yesterday"
        errs = "\n".join(cptw.validate_against_schema(p, self.plan_schema))
        for frag in ("must equal 'ShadowMatrix CDF'", "not one of", "does not match pattern", "above maximum 14",
                     "fewer than minItems", "not an RFC 3339 date-time"):
            self.assertIn(frag, errs)

    def test_bool_is_not_integer(self):
        p = copy.deepcopy(self.plan)
        first_binding(p)["alertLevel"] = True
        self.assertTrue(any("expected type integer" in e for e in cptw.validate_against_schema(p, self.plan_schema)))

    def test_manifest_command_pattern(self):
        m = copy.deepcopy(self.manifest)
        m["families"][0]["deception"]["command"] = "rm -rf /"
        self.assertTrue(any("does not match pattern" in e for e in cptw.validate_against_schema(m, self.manifest_schema)))

    def test_jsonschema_package_hook_reports_availability(self):
        avail, errs = cptw.validate_with_jsonschema_package(self.plan, self.plan_schema)
        if avail:
            self.assertEqual(errs, [])
        else:
            self.assertEqual(errs, [])


# ----------------------------------------------------------------------------------
class TestRejections(TempDirMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.plan = _load(FIXTURE_PLAN)
        self.manifest = _load(MANIFEST)
        self.profile = _load(PROFILE)

    def test_unknown_asset_type(self):
        first_binding(self.plan)["assetType"] = "registry_key"
        self.assert_rejected("not one of", plan=self.plan)

    def test_empty_identifiers(self):
        b = first_binding(self.plan)
        b["bindingId"] = ""
        self.assert_rejected("bindingId", plan=self.plan)
        p = _load(FIXTURE_PLAN)
        first_binding(p)["value"] = ""
        self.assert_rejected("value", plan=p)
        p = _load(FIXTURE_PLAN)
        first_binding(p)["value"] = "   "
        self.assert_rejected("empty identifier", plan=p)
        p = _load(FIXTURE_PLAN)
        first_binding(p)["endpoint"] = ""
        self.assert_rejected("endpoint", plan=p)
        p = _load(FIXTURE_PLAN)
        p["planMetadata"]["planId"] = ""
        self.assert_rejected("planId", plan=p)

    def test_duplicate_binding_ids(self):
        self.plan["techniques"][1]["monitoringBindings"][0]["bindingId"] = "bind-w1-s3-001"
        self.assert_rejected("duplicate bindingId", plan=self.plan)

    def test_duplicate_canonical_keys_same_list(self):
        # W5 file path duplicated into W4's binding: same list, same key -> compile error, not silent overwrite.
        self.plan["techniques"][3]["monitoringBindings"][0]["value"] = "/opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key"
        self.manifest["families"][3]["deception"]["value"] = "/opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key"
        self.assert_rejected("duplicate canonical CDB key", plan=self.plan, manifest=self.manifest)

    def test_duplicate_canonical_after_normalisation(self):
        # Different original spellings that canonicalize identically are still duplicates.
        tech = self.plan["techniques"][2]
        b2 = copy.deepcopy(tech["monitoringBindings"][0])
        b2["bindingId"] = "bind-w3-dns-002"
        b2["value"] = "VAULT-BACKUP.shadow.test."
        tech["monitoringBindings"].append(b2)
        self.assert_rejected("duplicate canonical CDB key", plan=self.plan)

    def test_file_path_outside_lab(self):
        b = self.plan["techniques"][3]["monitoringBindings"][0]
        b["value"] = "/etc/passwd"
        self.manifest["families"][3]["deception"]["value"] = "/etc/passwd"
        self.assert_rejected("outside the lab directory", plan=self.plan, manifest=self.manifest)

    def test_file_path_traversal_outside_lab(self):
        b = self.plan["techniques"][3]["monitoringBindings"][0]
        b["value"] = "/opt/shadowmatrix-wazuh-lab/fim/../../../etc/shadow"
        self.manifest["families"][3]["deception"]["value"] = b["value"]
        self.assert_rejected("outside the lab directory", plan=self.plan, manifest=self.manifest)

    def test_invalid_ip_address(self):
        tech = self.plan["techniques"][0]
        b = copy.deepcopy(tech["monitoringBindings"][0])
        b.update(bindingId="bind-ip-001", assetType="ip_address", value="300.1.1.1", sensor="suricata_eve")
        tech["monitoringBindings"].append(b)
        self.assert_rejected("not a valid IPv4/IPv6 address", plan=self.plan)

    def test_valid_ipv4_accepted(self):
        tech = self.plan["techniques"][0]
        b = copy.deepcopy(tech["monitoringBindings"][0])
        b.update(bindingId="bind-ip-001", assetType="ip_address", value="10.9.8.7", sensor="suricata_eve")
        tech["monitoringBindings"].append(b)
        prof = copy.deepcopy(self.profile)
        prof["sensors"]["suricata_eve"] = dict(prof["sensors"]["linux_auditd"], family="W6", ruleIdBase=110150, ruleIdMax=110159,
                                               fieldConditions=[], listField="src_ip")
        report, out = self.compile(plan=self.plan, profile=prof)
        with open(os.path.join(out, "cdb", "shadowmatrix-ips"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "10.9.8.7:bind-ip-001\n")

    def test_valid_ipv6_rejected_as_unrepresentable_cdb_key(self):
        tech = self.plan["techniques"][0]
        b = copy.deepcopy(tech["monitoringBindings"][0])
        b.update(bindingId="bind-ip-001", assetType="ip_address", value="2001:db8::1", sensor="suricata_eve")
        tech["monitoringBindings"].append(b)
        prof = copy.deepcopy(self.profile)
        prof["sensors"]["suricata_eve"] = dict(prof["sensors"]["linux_auditd"], family="W6", ruleIdBase=110150, ruleIdMax=110159)
        self.assert_rejected("CDB key/value delimiter", plan=self.plan, profile=prof)

    def test_alert_level_out_of_range(self):
        first_binding(self.plan)["alertLevel"] = 9
        self.assert_rejected("below minimum 10", plan=self.plan)
        p = _load(FIXTURE_PLAN)
        first_binding(p)["alertLevel"] = 15
        self.assert_rejected("above maximum 14", plan=p)

    def test_asset_class_not_deception(self):
        first_binding(self.plan)["assetClass"] = "control"
        self.assert_rejected("must equal 'deception'", plan=self.plan)

    def test_schema_version_mismatch(self):
        self.plan["planMetadata"]["schemaVersion"] = "1.0.0"
        self.assert_rejected("must equal '1.1.0'", plan=self.plan)

    def test_control_leak_rejected(self):
        # Control asset that canonicalizes to a deception key must be refused.
        self.manifest["families"][2]["control"]["value"] = "VAULT-BACKUP.shadow.test."
        exc = self.assert_rejected("controls must never enter CDB lists", manifest=self.manifest)
        self.assertTrue(any("W3" in e for e in exc.errors))

    def test_control_equal_to_deception_rejected(self):
        self.manifest["families"][1]["control"]["value"] = "decoy_finance_ledger"
        self.assert_rejected("control value equals the deception value", manifest=self.manifest)

    def test_manifest_binding_unknown_or_mismatched(self):
        self.manifest["families"][0]["bindingId"] = "bind-nope-001"
        self.assert_rejected("not declared in the plan", manifest=self.manifest)
        m = _load(MANIFEST)
        m["families"][0]["deception"]["value"] = "s3://other/x"
        self.assert_rejected("differs from plan binding value", manifest=m)
        m = _load(MANIFEST)
        m["planId"] = "another-plan-01"
        self.assert_rejected("does not match plan planId", manifest=m)

    def test_unknown_sensor_in_plan(self):
        first_binding(self.plan)["sensor"] = "netflow"
        self.assert_rejected("not one of", plan=self.plan)

    def test_profile_disagreeing_with_contract_list_names(self):
        self.profile["listNames"]["url"] = "shadowmatrix-links"
        self.assert_rejected("disagrees with CONTRACT", profile=self.profile)

    def test_profile_missing_sensor_entry(self):
        del self.profile["sensors"]["wazuh_fim"]
        self.assert_rejected("no entry in the calibration profile", profile=self.profile)

    def test_profile_overlapping_rule_ranges(self):
        self.profile["sensors"]["wazuh_fim"]["ruleIdBase"] = 110120
        self.assert_rejected("overlaps", profile=self.profile)

    def test_all_errors_reported_together(self):
        first_binding(self.plan)["assetClass"] = "control"
        first_binding(self.plan)["alertLevel"] = 99
        exc = self.assert_rejected("deception", plan=self.plan)
        self.assertGreaterEqual(len(exc.errors), 2)


# ----------------------------------------------------------------------------------
class TestOutputs(TempDirMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.report, self.out = self.compile()

    def read(self, rel):
        with open(os.path.join(self.out, rel), "rb") as fh:
            return fh.read()

    def test_all_six_lists_emitted_including_empty(self):
        for name in cptw.LIST_EMISSION_ORDER:
            self.assertTrue(os.path.isfile(os.path.join(self.out, "cdb", name)), name)
        self.assertEqual(self.read("cdb/shadowmatrix-ips"), b"")
        self.assertEqual(self.read("cdb/shadowmatrix-urls"), b"")

    def test_list_contents_sorted_key_bindingid(self):
        self.assertEqual(
            self.read("cdb/shadowmatrix-filepaths").decode(),
            "/opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key:bind-w5-audit-001\n"
            "/opt/shadowmatrix-wazuh-lab/fim/decoy-payroll-2026.xlsx:bind-w4-fim-001\n",
        )
        self.assertEqual(self.read("cdb/shadowmatrix-cloud-resources").decode(), "/shadowmatrix-finance-decoy/acquisition-plan.pdf:bind-w1-s3-001\n")
        self.assertEqual(self.read("cdb/shadowmatrix-databases").decode(), "decoy_finance_ledger:bind-w2-pg-001\n")
        self.assertEqual(self.read("cdb/shadowmatrix-hostnames").decode(), "vault-backup.shadow.test:bind-w3-dns-001\n")

    def test_controls_absent_from_every_list(self):
        manifest = _load(MANIFEST)
        blob = b"".join(self.read(f"cdb/{n}") for n in cptw.LIST_EMISSION_ORDER)
        for fam in manifest["families"]:
            cval = fam["control"]["value"]
            plan_type = {"W1": "cloud_resource", "W2": "database_name", "W3": "hostname", "W4": "file_path", "W5": "file_path"}[fam["family"]]
            self.assertNotIn(cptw.canonicalize(plan_type, cval).encode(), blob)

    def test_rules_xml_structure(self):
        xml = self.read("rules/shadowmatrix_rules.xml").decode()
        root = ET.fromstring(xml)
        self.assertEqual(root.tag, "group")
        self.assertEqual(root.attrib["name"], "shadowmatrix,")
        rules = root.findall("rule")
        self.assertEqual([r.attrib["id"] for r in rules], ["110100", "110110", "110120", "110130", "110140"])
        for r in rules:
            self.assertEqual(r.attrib["level"], "12")
            self.assertEqual(r.find("group").text, "shadowmatrix,deception_asset,")
            lst = r.find("list")
            self.assertEqual(lst.attrib["lookup"], "match_key")
            self.assertTrue(lst.text.startswith("etc/lists/shadowmatrix-"))
            desc = r.find("description").text
            self.assertIn("ShadowMatrix deception asset W", desc)
            self.assertIn(f"$({lst.attrib['field']})", desc)
            self.assertIsNone(r.find("options"))
        w1 = rules[0]
        self.assertEqual(w1.find("decoded_as").text, "json")
        self.assertEqual(w1.find("field").attrib["name"], "shadowmatrix_sensor")
        self.assertEqual(rules[2].find("decoded_as").text, "shadowmatrix-bind9-querylog")
        self.assertIsNone(rules[2].find("if_sid"))
        self.assertEqual(rules[3].find("if_sid").text, "550,553,554")  # calibrated 2026-09-10: 551/552 do not exist in Wazuh 4.14.7
        self.assertEqual(rules[4].find("if_group").text, "audit")
        self.assertNotIn("<options>", xml)

    def test_rules_use_profile_field_names_not_hardcoded(self):
        prof = _load(PROFILE)
        prof["sensors"]["localstack_proxy_json"]["listField"] = "uri_observed"
        prof["sensors"]["localstack_proxy_json"]["parentCondition"] = {"type": "if_sid", "value": "86601"}
        _, out = self.compile(profile=prof, out=os.path.join(self.tmp, "out2"))
        with open(os.path.join(out, "rules", "shadowmatrix_rules.xml"), encoding="utf-8") as fh:
            xml = fh.read()
        self.assertIn('<list field="uri_observed"', xml)
        self.assertIn("$(uri_observed)", xml)
        self.assertIn("<if_sid>86601</if_sid>", xml)
        self.assertNotIn("request_path", xml)

    def test_level_clamped_in_rules_and_manifest(self):
        # Bypass schema bounds by clamping directly and via a profile-driven path: clamp helper.
        self.assertEqual(cptw.clamp_level(3), 10)
        self.assertEqual(cptw.clamp_level(99), 14)
        self.assertEqual(cptw.clamp_level(12), 12)

    def test_compiled_asset_manifest(self):
        m = json.loads(self.read("cdb/compiled-asset-manifest.json"))
        self.assertEqual(m["planId"], "wazuh-study-plan-01")
        self.assertEqual([e["bindingId"] for e in m["entries"]],
                         ["bind-w1-s3-001", "bind-w2-pg-001", "bind-w3-dns-001", "bind-w4-fim-001", "bind-w5-audit-001"])
        e = m["entries"][0]
        for key in ("planId", "techniqueId", "bindingId", "originalValue", "canonicalValue", "sensor", "actions", "listFile", "ruleId", "canonicalValueSha256"):
            self.assertIn(key, e)
        self.assertEqual(e["techniqueId"], "SDF-DP06")
        self.assertEqual(e["canonicalValue"], "/shadowmatrix-finance-decoy/acquisition-plan.pdf")
        self.assertEqual(e["canonicalValueSha256"], cptw.sha256_text(e["canonicalValue"]))
        self.assertEqual(e["listFile"], "cdb/shadowmatrix-cloud-resources")
        self.assertEqual(e["ruleId"], 110100)
        self.assertEqual(m["entries"][4]["techniqueId"], "SDF-DP06")
        self.assertEqual(m["entries"][3]["techniqueId"], "SDF-DP02")
        self.assertNotIn("compiledAtUtc", m)

    def test_compile_report(self):
        r = json.loads(self.read("compile-report.json"))
        self.assertEqual(r["inputs"]["plan"]["sha256"], cptw.sha256_file(FIXTURE_PLAN))
        self.assertEqual(r["inputs"]["calibrationProfile"]["sha256"], cptw.sha256_file(PROFILE))
        self.assertEqual(r["counts"]["bindings"], 5)
        self.assertEqual(r["counts"]["rules"], 5)
        self.assertEqual(r["counts"]["cdbEntriesPerList"]["shadowmatrix-ips"], 0)
        self.assertEqual(r["counts"]["cdbEntriesPerList"]["shadowmatrix-filepaths"], 2)
        self.assertIsInstance(r["compileWallClockSeconds"], float)
        self.assertTrue(r["compiledAtUtc"].endswith("Z"))
        self.assertFalse(any("UNCALIBRATED" in w for w in r["warnings"]))  # profile is calibrated (2026-09-10); no uncalibrated warning may remain

    def test_checksums_cover_all_generated_files_and_verify(self):
        lines = self.read("checksums.sha256").decode().splitlines()
        listed = {}
        for ln in lines:
            h, rel = ln.split("  ", 1)
            listed[rel] = h
        for rel, h in listed.items():
            self.assertEqual(cptw.sha256_file(os.path.join(self.out, rel)), h, rel)
        expected = {f"cdb/{n}" for n in cptw.LIST_EMISSION_ORDER} | {"cdb/compiled-asset-manifest.json", "rules/shadowmatrix_rules.xml"}
        self.assertTrue(expected.issubset(listed))
        self.assertTrue(any(k.startswith("rules/logtest-samples/") for k in listed))
        self.assertNotIn("compile-report.json", listed)

    def test_logtest_samples_directory(self):
        d = os.path.join(self.out, "rules", "logtest-samples")
        names = sorted(os.listdir(d))
        self.assertIn("README.md", names)
        with open(os.path.join(d, "README.md"), encoding="utf-8") as fh:
            self.assertIn("UNCALIBRATED SAMPLES", fh.read())
        self.assertIn("W1-localstack_proxy_json-positive.log", names)
        self.assertIn("W1-localstack_proxy_json-control.log", names)
        with open(os.path.join(d, "W1-localstack_proxy_json-positive.log"), encoding="utf-8") as fh:
            self.assertIn("/shadowmatrix-finance-decoy/acquisition-plan.pdf", fh.read())
        with open(os.path.join(d, "W3-bind9_querylog-control.log"), encoding="utf-8") as fh:
            self.assertIn("intranet-wiki.shadow.test", fh.read())

    def test_no_timestamps_in_generated_cdb_or_rules(self):
        for rel in [f"cdb/{n}" for n in cptw.LIST_EMISSION_ORDER] + ["cdb/compiled-asset-manifest.json", "rules/shadowmatrix_rules.xml"]:
            self.assertNotIn(b"2026-09-1", self.read(rel), rel)  # no compile-date leakage
            self.assertNotIn(b"compiledAt", self.read(rel), rel)


# ----------------------------------------------------------------------------------
class TestDeterminism(TempDirMixin, unittest.TestCase):
    def test_two_compiles_identical(self):
        ok, diffs = cptw.check_determinism(FIXTURE_PLAN, MANIFEST, PROFILE)
        self.assertTrue(ok, diffs)

    def test_hashes_stable_across_out_dirs(self):
        r1, _ = self.compile(out=os.path.join(self.tmp, "a"))
        r2, _ = self.compile(out=os.path.join(self.tmp, "b"))
        self.assertEqual(r1["outputs"], r2["outputs"])

    def test_technique_order_does_not_change_outputs(self):
        plan = _load(FIXTURE_PLAN)
        plan["techniques"].reverse()
        r1, a = self.compile(out=os.path.join(self.tmp, "a"))
        r2, b = self.compile(plan=plan, out=os.path.join(self.tmp, "b"))
        # compiled-asset-manifest.json records planSha256, which legitimately differs for a reordered file;
        # everything else (CDB lists, rules, samples) must be byte-identical.
        strip = lambda d: {k: v for k, v in d.items() if k not in ("cdb/compiled-asset-manifest.json", "checksums.sha256")}
        self.assertEqual(strip(r1["outputs"]), strip(r2["outputs"]))
        m1 = _load(os.path.join(a, "cdb", "compiled-asset-manifest.json"))
        m2 = _load(os.path.join(b, "cdb", "compiled-asset-manifest.json"))
        self.assertEqual(m1["entries"], m2["entries"])

    def test_render_cdb_lists_pure_and_sorted(self):
        entries = [
            {"listName": "shadowmatrix-hostnames", "canonicalValue": "b.shadow.test", "bindingId": "bind-b-001"},
            {"listName": "shadowmatrix-hostnames", "canonicalValue": "a.shadow.test", "bindingId": "bind-a-001"},
        ]
        out = cptw.render_cdb_lists(entries)
        self.assertEqual(set(out), set(cptw.LIST_EMISSION_ORDER))
        self.assertEqual(out["shadowmatrix-hostnames"], "a.shadow.test:bind-a-001\nb.shadow.test:bind-b-001\n")
        self.assertEqual(out["shadowmatrix-ips"], "")


# ----------------------------------------------------------------------------------
class TestCli(TempDirMixin, unittest.TestCase):
    def test_main_success_and_failure_codes(self):
        out = os.path.join(self.tmp, "out")
        rc = cptw.main(["--plan", FIXTURE_PLAN, "--trial-manifest", MANIFEST, "--profile", PROFILE, "--out", out, "--check-determinism"])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(os.path.join(out, "compile-report.json")))
        bad = _load(FIXTURE_PLAN)
        bad["planMetadata"]["schemaVersion"] = "9.9.9"
        bad_path = self.dump("bad.json", bad)
        rc = cptw.main(["--plan", bad_path, "--trial-manifest", MANIFEST, "--profile", PROFILE, "--out", os.path.join(self.tmp, "out2")])
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "out2", "rules", "shadowmatrix_rules.xml")))

    def test_official_trial_manifest_matches_contract(self):
        m = _load(MANIFEST)
        self.assertEqual((m["seed"], m["alertWindowSeconds"], m["trialsPerClassPerFamily"]), (20260910, 60, 10))
        self.assertEqual([f["family"] for f in m["families"]], ["W1", "W2", "W3", "W4", "W5"])
        for f in m["families"]:
            n = f["family"][1:].lower()
            self.assertEqual(f["deception"]["command"], f"families/w{n}.sh positive")
            self.assertEqual(f["control"]["command"], f"families/w{n}.sh control")


class TestCommittedConfigProvenance(unittest.TestCase):
    """The committed config/ tree must be compiled from inputs/minimal-plan.json (PROTOCOL C1), not a fixture."""

    OFFICIAL_PLAN = os.path.join(BENCH_DIR, "inputs", "minimal-plan.json")
    CONFIG_DIR = os.path.join(BENCH_DIR, "config")

    def test_compile_report_names_official_plan(self):
        r = _load(os.path.join(self.CONFIG_DIR, "compile-report.json"))
        self.assertEqual(r["inputs"]["plan"]["sha256"], cptw.sha256_file(self.OFFICIAL_PLAN))
        self.assertEqual(os.path.basename(r["inputs"]["plan"]["path"]), "minimal-plan.json")
        self.assertEqual(r["inputs"]["trialManifest"]["sha256"], cptw.sha256_file(MANIFEST))
        self.assertEqual(r["inputs"]["calibrationProfile"]["sha256"], cptw.sha256_file(PROFILE))

    def test_asset_manifest_names_official_plan_and_profile(self):
        m = _load(os.path.join(self.CONFIG_DIR, "cdb", "compiled-asset-manifest.json"))
        self.assertEqual(m["planSha256"], cptw.sha256_file(self.OFFICIAL_PLAN))
        self.assertEqual(m["profileSha256"], cptw.sha256_file(PROFILE))

    def test_committed_checksums_verify(self):
        lines = open(os.path.join(self.CONFIG_DIR, "checksums.sha256"), encoding="utf-8").read().splitlines()
        self.assertTrue(lines)
        for ln in lines:
            h, rel = ln.split("  ", 1)
            self.assertEqual(cptw.sha256_file(os.path.join(self.CONFIG_DIR, rel)), h, rel)

    def test_committed_rules_match_profile(self):
        xml = open(os.path.join(self.CONFIG_DIR, "rules", "shadowmatrix_rules.xml"), encoding="utf-8").read()
        prof = _load(PROFILE)
        for cfg in prof["sensors"].values():
            pc = cfg["parentCondition"]
            self.assertIn(f"<{pc['type']}>{pc['value']}</{pc['type']}>", xml, cfg["family"])


if __name__ == "__main__":
    unittest.main()
