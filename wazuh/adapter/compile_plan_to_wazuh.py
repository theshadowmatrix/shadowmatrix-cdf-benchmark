#!/usr/bin/env python3
"""compile-plan-to-wazuh: standalone adapter for the ShadowMatrix planner-to-Wazuh benchmark.

Compiles a minimal planner export (schemas/minimal-plan-wazuh-v1.schema.json) plus a
trial manifest (schemas/trial-manifest-v1.schema.json) and a calibration profile
(adapter/calibration-profile.json) into:

  <out>/cdb/shadowmatrix-filepaths            CDB list  (key:bindingId, sorted; always emitted)
  <out>/cdb/shadowmatrix-cloud-resources
  <out>/cdb/shadowmatrix-databases
  <out>/cdb/shadowmatrix-hostnames
  <out>/cdb/shadowmatrix-ips
  <out>/cdb/shadowmatrix-urls
  <out>/cdb/compiled-asset-manifest.json      per-binding provenance (no timestamps)
  <out>/rules/shadowmatrix_rules.xml          Wazuh 4.x rules generated from the calibration profile
  <out>/rules/logtest-samples/*               UNCALIBRATED wazuh-logtest sample lines per family
  <out>/compile-report.json                   hashes, counts, timing, warnings (the ONLY file with timestamps)
  <out>/checksums.sha256                      sha256 of every other generated file

Python 3.12 standard library only. Does not import the planner, the website, or the
technique catalogue. Decoded Wazuh field names come exclusively from the calibration
profile; nothing here hardcodes them.

Exit codes: 0 success, 2 validation/compile error, 3 determinism check failed, 4 usage error.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import time
from typing import Any
from xml.sax.saxutils import escape as _xml_escape
from xml.sax.saxutils import quoteattr as _xml_quoteattr

ADAPTER_NAME = "compile-plan-to-wazuh"
ADAPTER_VERSION = "1.0.0"
REQUIRED_PLAN_SCHEMA_VERSION = "1.1.0"
REQUIRED_MANIFEST_VERSION = "1.0.0"

# Lab scope for file_path assets (CONTRACT section 2). Paths must be strictly below this root.
LAB_ROOT = "/opt/shadowmatrix-wazuh-lab/"

ALERT_LEVEL_MIN = 10
ALERT_LEVEL_MAX = 14

ASSET_TYPES = ("file_path", "cloud_resource", "database_name", "ip_address", "url", "hostname")
SENSORS = (
    "localstack_proxy_json",
    "postgresql_jsonlog",
    "bind9_querylog",
    "wazuh_fim",
    "linux_auditd",
    "suricata_eve",
    "web_accesslog",
)

# CONTRACT section 4: the six list names, in emission order. The profile carries the
# assetType -> listName map as well, but the set of names is fixed by the contract and
# the adapter refuses a profile that disagrees.
CONTRACT_LIST_NAMES = {
    "file_path": "shadowmatrix-filepaths",
    "cloud_resource": "shadowmatrix-cloud-resources",
    "database_name": "shadowmatrix-databases",
    "hostname": "shadowmatrix-hostnames",
    "ip_address": "shadowmatrix-ips",
    "url": "shadowmatrix-urls",
}
LIST_EMISSION_ORDER = (
    "shadowmatrix-filepaths",
    "shadowmatrix-cloud-resources",
    "shadowmatrix-databases",
    "shadowmatrix-hostnames",
    "shadowmatrix-ips",
    "shadowmatrix-urls",
)

CDB_DELIMITER = ":"
PARENT_CONDITION_TYPES = ("decoded_as", "if_sid", "if_group")

_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PLAN_SCHEMA = os.path.normpath(os.path.join(_HERE, "..", "schemas", "minimal-plan-wazuh-v1.schema.json"))
DEFAULT_MANIFEST_SCHEMA = os.path.normpath(os.path.join(_HERE, "..", "schemas", "trial-manifest-v1.schema.json"))
DEFAULT_PROFILE = os.path.join(_HERE, "calibration-profile.json")


class CompileError(Exception):
    """Raised with a list of human-readable error strings. Any error aborts compilation."""

    def __init__(self, errors: list[str] | str):
        if isinstance(errors, str):
            errors = [errors]
        self.errors = list(errors)
        super().__init__("\n".join(self.errors))


# ----------------------------------------------------------------------------------
# Hashing helpers
# ----------------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj: Any) -> str:
    """Deterministic JSON text: sorted keys, fixed separators, trailing newline, no NaN."""
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"


# ----------------------------------------------------------------------------------
# Canonicalization (CONTRACT section 4). Pure functions; unit-tested.
# ----------------------------------------------------------------------------------

def canonicalize_cloud_resource(value: str) -> str:
    """s3://Bucket/key?x=y  ->  /bucket/key   (lowercase bucket, key verbatim, no query string)."""
    if not isinstance(value, str) or not value.startswith("s3://"):
        raise CompileError(f"cloud_resource value must use the s3://bucket/key form: {value!r}")
    rest = value[len("s3://"):]
    rest = rest.split("?", 1)[0].split("#", 1)[0]
    if "/" not in rest:
        raise CompileError(f"cloud_resource value must contain a bucket and an object key: {value!r}")
    bucket, key = rest.split("/", 1)
    if not bucket or not key:
        raise CompileError(f"cloud_resource value must contain a non-empty bucket and key: {value!r}")
    return f"/{bucket.lower()}/{key}"


def canonicalize_database_name(value: str) -> str:
    return value


def canonicalize_hostname(value: str) -> str:
    """Lowercase, single trailing dot removed."""
    v = value.lower()
    if v.endswith("."):
        v = v[:-1]
    if not v:
        raise CompileError(f"hostname canonicalizes to an empty string: {value!r}")
    return v


def canonicalize_file_path(value: str) -> str:
    return value


def canonicalize_ip_address(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise CompileError(f"ip_address is not a valid IPv4/IPv6 address: {value!r} ({exc})") from exc
    return value


def canonicalize_url(value: str) -> str:
    return value


CANONICALIZERS = {
    "cloud_resource": canonicalize_cloud_resource,
    "database_name": canonicalize_database_name,
    "hostname": canonicalize_hostname,
    "file_path": canonicalize_file_path,
    "ip_address": canonicalize_ip_address,
    "url": canonicalize_url,
}


def canonicalize(asset_type: str, value: str) -> str:
    if asset_type not in CANONICALIZERS:
        raise CompileError(f"unknown assetType {asset_type!r}; allowed: {', '.join(ASSET_TYPES)}")
    return CANONICALIZERS[asset_type](value)


def is_lab_file_path(value: str) -> bool:
    """True iff value is an absolute POSIX path strictly below LAB_ROOT with no '.'/'..' segments."""
    if not isinstance(value, str) or not value.startswith(LAB_ROOT):
        return False
    if len(value) <= len(LAB_ROOT):
        return False
    if "\x00" in value or "\n" in value or "\r" in value:
        return False
    segments = value.split("/")
    if any(seg in (".", "..") for seg in segments):
        return False
    if "//" in value or value.endswith("/"):
        return False
    return True


# ----------------------------------------------------------------------------------
# Hand-rolled JSON-Schema subset validator (mirrors the two published schemas)
# ----------------------------------------------------------------------------------

_DATE_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)


def _json_type_ok(value: Any, typ: str) -> bool:
    if typ == "object":
        return isinstance(value, dict)
    if typ == "array":
        return isinstance(value, list)
    if typ == "string":
        return isinstance(value, str)
    if typ == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if typ == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if typ == "boolean":
        return isinstance(value, bool)
    if typ == "null":
        return value is None
    raise CompileError(f"schema uses unsupported type {typ!r}")


def _resolve_ref(root: dict, ref: str) -> dict:
    if not ref.startswith("#/"):
        raise CompileError(f"schema $ref not supported: {ref!r}")
    node: Any = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise CompileError(f"schema $ref target missing: {ref!r}")
        node = node[part]
    return node


def validate_against_schema(instance: Any, schema: dict, *, root: dict | None = None, path: str = "$") -> list[str]:
    """Validate `instance` against the JSON-Schema subset used by this project.

    Supported keywords: $ref, type, const, enum, pattern, minLength, maxLength, minItems,
    maxItems, minimum, maximum, required, properties, additionalProperties, items,
    format(date-time). Returns a list of error strings (empty == valid).
    """
    root = root if root is not None else schema
    errors: list[str] = []
    if "$ref" in schema:
        target = _resolve_ref(root, schema["$ref"])
        merged = {k: v for k, v in schema.items() if k != "$ref"}
        errors.extend(validate_against_schema(instance, target, root=root, path=path))
        if merged:
            errors.extend(validate_against_schema(instance, merged, root=root, path=path))
        return errors

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}, got {instance!r}")
        return errors
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} is not one of {schema['enum']!r}")
        return errors
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_json_type_ok(instance, t) for t in types):
            errors.append(f"{path}: expected type {'/'.join(types)}, got {type(instance).__name__}")
            return errors

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: string longer than maxLength {schema['maxLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")
        if schema.get("format") == "date-time" and not _valid_date_time(instance):
            errors.append(f"{path}: {instance!r} is not an RFC 3339 date-time")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance!r} is below minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance!r} is above maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array has fewer than minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: array has more than maxItems {schema['maxItems']}")
        if "items" in schema:
            for i, item in enumerate(instance):
                errors.extend(validate_against_schema(item, schema["items"], root=root, path=f"{path}[{i}]"))

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required property {req!r}")
        for key, val in instance.items():
            if key in props:
                errors.extend(validate_against_schema(val, props[key], root=root, path=f"{path}.{key}"))
            else:
                addl = schema.get("additionalProperties", True)
                if addl is False:
                    errors.append(f"{path}: additional property {key!r} is not allowed")
                elif isinstance(addl, dict):
                    errors.extend(validate_against_schema(val, addl, root=root, path=f"{path}.{key}"))
    return errors


def _valid_date_time(s: str) -> bool:
    if not _DATE_TIME_RE.match(s):
        return False
    try:
        _dt.datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return False
    return True


def validate_with_jsonschema_package(instance: Any, schema: dict) -> tuple[bool, list[str]]:
    """Optional: use the third-party jsonschema package if importable.

    Returns (package_available, errors)."""
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return False, []
    validator_cls = getattr(jsonschema, "Draft202012Validator", None) or jsonschema.Draft7Validator
    validator = validator_cls(schema)
    errs = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    return True, [f"$.{'.'.join(str(p) for p in e.absolute_path)}: {e.message}" for e in errs]


# ----------------------------------------------------------------------------------
# Loading and semantic validation
# ----------------------------------------------------------------------------------

def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        try:
            return json.load(fh)
        except json.JSONDecodeError as exc:
            raise CompileError(f"{path}: invalid JSON: {exc}") from exc


def iter_bindings(plan: dict):
    for t_idx, tech in enumerate(plan.get("techniques", [])):
        for b_idx, binding in enumerate(tech.get("monitoringBindings", [])):
            yield t_idx, tech, b_idx, binding


def validate_plan_semantics(plan: dict) -> list[str]:
    """Design section 5 rules that the JSON schema alone cannot express."""
    errors: list[str] = []
    meta = plan.get("planMetadata", {})
    if meta.get("schemaVersion") != REQUIRED_PLAN_SCHEMA_VERSION:
        errors.append(f"$.planMetadata.schemaVersion: must be {REQUIRED_PLAN_SCHEMA_VERSION!r}, got {meta.get('schemaVersion')!r}")
    if not isinstance(meta.get("planId"), str) or not meta.get("planId", "").strip():
        errors.append("$.planMetadata.planId: empty identifier")

    seen_binding_ids: dict[str, str] = {}
    for t_idx, tech, b_idx, b in iter_bindings(plan):
        where = f"$.techniques[{t_idx}].monitoringBindings[{b_idx}]"
        if not isinstance(b, dict):
            errors.append(f"{where}: binding must be an object")
            continue
        bid = b.get("bindingId")
        if not isinstance(bid, str) or not bid.strip():
            errors.append(f"{where}.bindingId: empty identifier")
        elif bid in seen_binding_ids:
            errors.append(f"{where}.bindingId: duplicate bindingId {bid!r} (first seen at {seen_binding_ids[bid]})")
        else:
            seen_binding_ids[bid] = where
        for key in ("value", "endpoint", "sensor"):
            v = b.get(key)
            if not isinstance(v, str) or not v.strip():
                errors.append(f"{where}.{key}: empty identifier")
        actions = b.get("actions")
        if isinstance(actions, list):
            if not actions:
                errors.append(f"{where}.actions: must contain at least one action")
            for i, a in enumerate(actions):
                if not isinstance(a, str) or not a.strip():
                    errors.append(f"{where}.actions[{i}]: empty identifier")
        atype = b.get("assetType")
        if atype not in ASSET_TYPES:
            errors.append(f"{where}.assetType: unknown asset type {atype!r}")
        if b.get("assetClass") != "deception":
            errors.append(f"{where}.assetClass: must be 'deception', got {b.get('assetClass')!r}")
        if b.get("sensor") not in SENSORS:
            errors.append(f"{where}.sensor: unknown sensor {b.get('sensor')!r}")
        lvl = b.get("alertLevel")
        if not isinstance(lvl, int) or isinstance(lvl, bool) or not (ALERT_LEVEL_MIN <= lvl <= ALERT_LEVEL_MAX):
            errors.append(f"{where}.alertLevel: {lvl!r} is outside the approved range {ALERT_LEVEL_MIN}..{ALERT_LEVEL_MAX}")
        value = b.get("value")
        if isinstance(value, str) and value.strip():
            if atype == "file_path" and not is_lab_file_path(value):
                errors.append(f"{where}.value: file_path {value!r} is outside the lab directory {LAB_ROOT} (or not a clean absolute path)")
            if atype == "ip_address":
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    errors.append(f"{where}.value: {value!r} is not a valid IPv4/IPv6 address")
            if atype == "cloud_resource":
                try:
                    canonicalize_cloud_resource(value)
                except CompileError as exc:
                    errors.append(f"{where}.value: {exc.errors[0]}")
            if atype == "hostname":
                try:
                    canonicalize_hostname(value)
                except CompileError as exc:
                    errors.append(f"{where}.value: {exc.errors[0]}")
    return errors


def validate_manifest_semantics(manifest: dict, plan: dict) -> list[str]:
    errors: list[str] = []
    if manifest.get("manifestVersion") != REQUIRED_MANIFEST_VERSION:
        errors.append(f"manifest.manifestVersion: must be {REQUIRED_MANIFEST_VERSION!r}")
    plan_id = plan.get("planMetadata", {}).get("planId")
    if manifest.get("planId") != plan_id:
        errors.append(f"manifest.planId {manifest.get('planId')!r} does not match plan planId {plan_id!r}")
    bindings = {b["bindingId"]: b for _, _, _, b in iter_bindings(plan) if isinstance(b, dict) and isinstance(b.get("bindingId"), str)}
    seen_families: set[str] = set()
    seen_bids: set[str] = set()
    for i, fam in enumerate(manifest.get("families", [])):
        where = f"manifest.families[{i}]"
        if not isinstance(fam, dict):
            errors.append(f"{where}: must be an object")
            continue
        fname = fam.get("family")
        if fname in seen_families:
            errors.append(f"{where}.family: duplicate family {fname!r}")
        seen_families.add(fname)
        bid = fam.get("bindingId")
        if bid in seen_bids:
            errors.append(f"{where}.bindingId: duplicate bindingId {bid!r}")
        seen_bids.add(bid)
        b = bindings.get(bid)
        if b is None:
            errors.append(f"{where}.bindingId: {bid!r} is not declared in the plan")
            continue
        if fam.get("sensor") != b.get("sensor"):
            errors.append(f"{where}.sensor: {fam.get('sensor')!r} differs from plan binding sensor {b.get('sensor')!r}")
        dec = fam.get("deception", {})
        if isinstance(dec, dict) and dec.get("value") != b.get("value"):
            errors.append(f"{where}.deception.value: {dec.get('value')!r} differs from plan binding value {b.get('value')!r}")
        ctl = fam.get("control", {})
        if isinstance(ctl, dict):
            cval = ctl.get("value")
            if not isinstance(cval, str) or not cval.strip():
                errors.append(f"{where}.control.value: empty identifier")
            elif cval == b.get("value"):
                errors.append(f"{where}.control.value: control value equals the deception value {cval!r}")
    return errors


def validate_profile(profile: dict) -> list[str]:
    errors: list[str] = []
    for key in ("profileVersion", "calibrated", "calibratedAtUtc", "notes", "listNames", "sensors",
                "ruleGroupName", "alertGroups", "listPathPrefix", "listLookup"):
        if key not in profile:
            errors.append(f"profile: missing top-level key {key!r}")
    if errors:
        return errors
    if not isinstance(profile["calibrated"], bool):
        errors.append("profile.calibrated must be a boolean")
    if profile["listNames"] != CONTRACT_LIST_NAMES:
        errors.append("profile.listNames disagrees with CONTRACT section 4 list names")
    if not isinstance(profile["sensors"], dict):
        errors.append("profile.sensors must be an object")
        return errors
    used_ranges: list[tuple[int, int, str]] = []
    for sensor, cfg in profile["sensors"].items():
        where = f"profile.sensors.{sensor}"
        if sensor not in SENSORS:
            errors.append(f"{where}: unknown sensor")
            continue
        for key in ("family", "ruleIdBase", "ruleIdMax", "parentCondition", "fieldConditions",
                    "listField", "descriptionTemplate", "logtestSamples"):
            if key not in cfg:
                errors.append(f"{where}: missing key {key!r}")
        if errors:
            continue
        pc = cfg["parentCondition"]
        if not isinstance(pc, dict) or pc.get("type") not in PARENT_CONDITION_TYPES or not isinstance(pc.get("value"), str) or not pc["value"].strip():
            errors.append(f"{where}.parentCondition: must be {{type: {'|'.join(PARENT_CONDITION_TYPES)}, value: non-empty string}}")
        if not isinstance(cfg["fieldConditions"], list) or any(
            not isinstance(fc, dict) or not fc.get("name") or not isinstance(fc.get("value"), str) for fc in cfg["fieldConditions"]
        ):
            errors.append(f"{where}.fieldConditions: must be a list of {{name, value}}")
        if not isinstance(cfg["listField"], str) or not cfg["listField"].strip():
            errors.append(f"{where}.listField: empty")
        base, top = cfg["ruleIdBase"], cfg["ruleIdMax"]
        if not (isinstance(base, int) and isinstance(top, int) and 100000 <= base <= top <= 120000):
            errors.append(f"{where}: ruleIdBase/ruleIdMax must satisfy 100000 <= base <= max <= 120000")
        else:
            for lo, hi, other in used_ranges:
                if base <= hi and lo <= top:
                    errors.append(f"{where}: rule id range overlaps {other}")
            used_ranges.append((base, top, sensor))
        if "{field}" not in cfg["descriptionTemplate"] or "{family}" not in cfg["descriptionTemplate"]:
            errors.append(f"{where}.descriptionTemplate: must contain {{family}} and {{field}}")
        if cfg.get("actionField") is not None and not isinstance(cfg.get("actionValues"), list):
            errors.append(f"{where}: actionValues must be a list when actionField is set")
        ls = cfg["logtestSamples"]
        if not isinstance(ls, dict) or "positive" not in ls or "control" not in ls:
            errors.append(f"{where}.logtestSamples: must contain 'positive' and 'control'")
    return errors


# ----------------------------------------------------------------------------------
# Compilation
# ----------------------------------------------------------------------------------

def clamp_level(level: int) -> int:
    return max(ALERT_LEVEL_MIN, min(ALERT_LEVEL_MAX, int(level)))


def build_entries(plan: dict, profile: dict, warnings: list[str]) -> list[dict]:
    """Canonicalize every binding and assign rule IDs. Raises CompileError on duplicates."""
    entries: list[dict] = []
    for _, tech, _, b in iter_bindings(plan):
        canon = canonicalize(b["assetType"], b["value"])
        if CDB_DELIMITER in canon:
            raise CompileError(
                f"binding {b['bindingId']}: canonical key {canon!r} contains {CDB_DELIMITER!r}, "
                f"which is the CDB key/value delimiter and cannot be represented in a Wazuh CDB list"
            )
        if "\n" in canon or "\r" in canon:
            raise CompileError(f"binding {b['bindingId']}: canonical key contains a line break")
        sensor_cfg = profile["sensors"].get(b["sensor"])
        if sensor_cfg is None:
            raise CompileError(f"binding {b['bindingId']}: sensor {b['sensor']!r} has no entry in the calibration profile")
        level = clamp_level(b["alertLevel"])
        if level != b["alertLevel"]:
            warnings.append(f"binding {b['bindingId']}: alertLevel {b['alertLevel']} clamped to {level}")
        entries.append({
            "planId": plan["planMetadata"]["planId"],
            "techniqueId": tech["id"],
            "bindingId": b["bindingId"],
            "assetType": b["assetType"],
            "originalValue": b["value"],
            "canonicalValue": canon,
            "canonicalValueSha256": sha256_text(canon),
            "sensor": b["sensor"],
            "family": sensor_cfg["family"],
            "endpoint": b["endpoint"],
            "actions": list(b["actions"]),
            "alertLevel": level,
            "listName": profile["listNames"][b["assetType"]],
            "listFile": f"cdb/{profile['listNames'][b['assetType']]}",
            "ruleId": None,  # assigned below
        })

    # Duplicate canonical key within one list -> compile error (CONTRACT section 4).
    seen: dict[tuple[str, str], str] = {}
    dup_errors: list[str] = []
    for e in entries:
        k = (e["listName"], e["canonicalValue"])
        if k in seen:
            dup_errors.append(f"duplicate canonical CDB key {e['canonicalValue']!r} in list {e['listName']} (bindings {seen[k]} and {e['bindingId']})")
        else:
            seen[k] = e["bindingId"]
    if dup_errors:
        raise CompileError(dup_errors)

    # Rule id assignment: one rule per (sensor, level), levels ascending, ids from ruleIdBase.
    by_sensor: dict[str, set[int]] = {}
    for e in entries:
        by_sensor.setdefault(e["sensor"], set()).add(e["alertLevel"])
    rule_ids: dict[tuple[str, int], int] = {}
    for sensor in sorted(by_sensor):
        cfg = profile["sensors"][sensor]
        for offset, level in enumerate(sorted(by_sensor[sensor])):
            rid = cfg["ruleIdBase"] + offset
            if rid > cfg["ruleIdMax"]:
                raise CompileError(f"sensor {sensor}: too many distinct alert levels for rule id range {cfg['ruleIdBase']}-{cfg['ruleIdMax']}")
            rule_ids[(sensor, level)] = rid
    for e in entries:
        e["ruleId"] = rule_ids[(e["sensor"], e["alertLevel"])]

    entries.sort(key=lambda e: e["bindingId"])
    return entries


def check_control_leak(manifest: dict, plan: dict, entries: list[dict]) -> None:
    """Controls must never enter a CDB list: canonicalize each control and compare against all deception keys."""
    bindings = {b["bindingId"]: b for _, _, _, b in iter_bindings(plan)}
    deception_keys = {(e["listName"], e["canonicalValue"]) for e in entries}
    deception_any = {e["canonicalValue"] for e in entries}
    errors: list[str] = []
    for fam in manifest.get("families", []):
        b = bindings.get(fam["bindingId"])
        if b is None:
            continue
        cval = fam["control"]["value"]
        try:
            ccanon = canonicalize(b["assetType"], cval)
        except CompileError as exc:
            errors.append(f"family {fam['family']}: control value {cval!r} cannot be canonicalized: {exc.errors[0]}")
            continue
        if ccanon in deception_any:
            errors.append(
                f"family {fam['family']}: control asset {cval!r} canonicalizes to {ccanon!r}, which is a deception CDB key; "
                f"controls must never enter CDB lists"
            )
    if errors:
        raise CompileError(errors)


def render_cdb_lists(entries: list[dict]) -> dict[str, str]:
    """Return {listName: file text} for all six lists (empty lists -> empty file)."""
    out: dict[str, list[str]] = {name: [] for name in LIST_EMISSION_ORDER}
    for e in entries:
        out[e["listName"]].append(f"{e['canonicalValue']}{CDB_DELIMITER}{e['bindingId']}")
    return {name: "".join(line + "\n" for line in sorted(lines)) for name, lines in out.items()}


def _parent_condition_xml(pc: dict) -> str:
    t, v = pc["type"], pc["value"]
    return f"    <{t}>{_xml_escape(v)}</{t}>\n"


def render_rules_xml(entries: list[dict], profile: dict) -> str:
    """One <group name="shadowmatrix,"> block, one rule per (sensor, level), Wazuh 4.x syntax."""
    group_name = profile["ruleGroupName"]
    alert_groups = profile["alertGroups"]
    prefix = profile["listPathPrefix"]
    lookup = profile["listLookup"]
    rules: dict[int, str] = {}
    for e in entries:
        rid = e["ruleId"]
        if rid in rules:
            continue
        cfg = profile["sensors"][e["sensor"]]
        field = cfg["listField"]
        desc = cfg["descriptionTemplate"].replace("{family}", cfg["family"]).replace("{field}", field)
        body = [f'  <rule id="{rid}" level="{e["alertLevel"]}">\n']
        body.append(_parent_condition_xml(cfg["parentCondition"]))
        for fc in cfg["fieldConditions"]:
            body.append(f"    <field name={_xml_quoteattr(fc['name'])}>{_xml_escape(fc['value'])}</field>\n")
        if cfg.get("actionField"):
            pattern = "^(" + "|".join(re.escape(a) for a in cfg["actionValues"]) + ")$"
            body.append(f"    <field name={_xml_quoteattr(cfg['actionField'])}>{_xml_escape(pattern)}</field>\n")
        body.append(
            f"    <list field={_xml_quoteattr(field)} lookup={_xml_quoteattr(lookup)}>"
            f"{_xml_escape(prefix + e['listName'])}</list>\n"
        )
        body.append(f"    <description>{_xml_escape(desc)}</description>\n")
        body.append(f"    <group>{_xml_escape(alert_groups)}</group>\n")
        body.append("  </rule>\n")
        rules[rid] = "".join(body)
    lines = [
        "<!-- Generated by compile-plan-to-wazuh from calibration-profile.json. Do not edit by hand. -->\n",
        f"<group name={_xml_quoteattr(group_name)}>\n",
    ]
    for rid in sorted(rules):
        lines.append(rules[rid])
    lines.append("</group>\n")
    return "".join(lines)


def render_logtest_samples(entries: list[dict], manifest: dict, profile: dict) -> dict[str, str]:
    """{relative filename: text}. Uses the profile's sample templates; {value} -> canonical value."""
    files: dict[str, str] = {}
    fam_by_bid = {f["bindingId"]: f for f in manifest.get("families", [])}
    for e in entries:
        cfg = profile["sensors"][e["sensor"]]
        samples = cfg["logtestSamples"]
        fam = e["family"]
        files[f"{fam}-{e['sensor']}-positive.log"] = samples["positive"].replace("{value}", e["canonicalValue"]) + "\n"
        f = fam_by_bid.get(e["bindingId"])
        if f is not None:
            ccanon = canonicalize(e["assetType"], f["control"]["value"])
            files[f"{fam}-{e['sensor']}-control.log"] = samples["control"].replace("{value}", ccanon) + "\n"
    readme = (
        "# UNCALIBRATED SAMPLES\n\n"
        "Every *.log line in this directory is a PLACEHOLDER generated by compile-plan-to-wazuh from the\n"
        "`logtestSamples` templates in adapter/calibration-profile.json. They are guesses at the log shape\n"
        "each sensor produces and have NOT been observed on the lab. Calibration (design section 10) must\n"
        "replace each template with a real line captured from the sensor VM (192.168.56.24) so that\n"
        "`wazuh-logtest` exercises the generated rules against genuine telemetry.\n\n"
        "File naming: `<family>-<sensor>-positive.log` holds the deception asset (expected to match the\n"
        "ShadowMatrix rule); `<family>-<sensor>-control.log` holds the control asset from\n"
        "inputs/trial-manifest.json (expected NOT to match any ShadowMatrix rule).\n\n"
        "W4 (wazuh_fim) cannot be replayed through wazuh-logtest as plain text; its sample files are\n"
        "explanatory only. Calibration must retain the raw alerts.json record instead.\n"
    )
    files["README.md"] = readme
    return files


def compile_all(plan_path: str, manifest_path: str, profile_path: str, out_dir: str, *,
                plan_schema_path: str = DEFAULT_PLAN_SCHEMA, manifest_schema_path: str = DEFAULT_MANIFEST_SCHEMA,
                use_jsonschema: bool = False, write_report: bool = True) -> dict:
    """Full pipeline. Returns the compile report dict. Raises CompileError on any rejection."""
    t0 = time.perf_counter()
    started_utc = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    warnings: list[str] = []

    plan = load_json(plan_path)
    manifest = load_json(manifest_path)
    profile = load_json(profile_path)
    plan_schema = load_json(plan_schema_path)
    manifest_schema = load_json(manifest_schema_path)

    errors: list[str] = []
    errors += [f"plan: {e}" for e in validate_against_schema(plan, plan_schema)]
    errors += [f"manifest: {e}" for e in validate_against_schema(manifest, manifest_schema)]
    if errors:
        raise CompileError(errors)
    schema_backend = "builtin"
    if use_jsonschema:
        avail, js_errors = validate_with_jsonschema_package(plan, plan_schema)
        avail2, js_errors2 = validate_with_jsonschema_package(manifest, manifest_schema)
        if avail and avail2:
            schema_backend = "builtin+jsonschema"
            if js_errors or js_errors2:
                raise CompileError([f"plan(jsonschema): {e}" for e in js_errors] + [f"manifest(jsonschema): {e}" for e in js_errors2])
        else:
            warnings.append("--schema requested but the jsonschema package is not installed; built-in validator used alone")

    errors += validate_plan_semantics(plan)
    errors += validate_profile(profile)
    if errors:
        raise CompileError(errors)
    errors += validate_manifest_semantics(manifest, plan)
    if errors:
        raise CompileError(errors)

    if not profile.get("calibrated", False):
        warnings.append("calibration-profile.json has calibrated=false: rule conditions and list fields are UNCALIBRATED guesses")

    entries = build_entries(plan, profile, warnings)
    check_control_leak(manifest, plan, entries)

    plan_sensors = {e["sensor"] for e in entries}
    for fam in manifest.get("families", []):
        if fam["sensor"] not in plan_sensors:
            warnings.append(f"manifest family {fam['family']} sensor {fam['sensor']} has no plan binding; no rule generated")

    cdb_texts = render_cdb_lists(entries)
    rules_xml = render_rules_xml(entries, profile)
    samples = render_logtest_samples(entries, manifest, profile)
    asset_manifest = {
        "manifestVersion": "1.0.0",
        "adapter": ADAPTER_NAME,
        "adapterVersion": ADAPTER_VERSION,
        "planId": plan["planMetadata"]["planId"],
        "planSha256": sha256_file(plan_path),
        "profileSha256": sha256_file(profile_path),
        "profileCalibrated": bool(profile["calibrated"]),
        "entries": [
            {
                "planId": e["planId"],
                "techniqueId": e["techniqueId"],
                "bindingId": e["bindingId"],
                "family": e["family"],
                "assetType": e["assetType"],
                "originalValue": e["originalValue"],
                "canonicalValue": e["canonicalValue"],
                "canonicalValueSha256": e["canonicalValueSha256"],
                "sensor": e["sensor"],
                "endpoint": e["endpoint"],
                "actions": e["actions"],
                "alertLevel": e["alertLevel"],
                "listFile": e["listFile"],
                "ruleId": e["ruleId"],
            }
            for e in entries
        ],
    }

    # ---- write files ----
    cdb_dir = os.path.join(out_dir, "cdb")
    rules_dir = os.path.join(out_dir, "rules")
    samples_dir = os.path.join(rules_dir, "logtest-samples")
    os.makedirs(cdb_dir, exist_ok=True)
    os.makedirs(samples_dir, exist_ok=True)
    # Remove stale generated samples so the directory reflects exactly this compile.
    for name in os.listdir(samples_dir):
        p = os.path.join(samples_dir, name)
        if os.path.isfile(p):
            os.remove(p)

    written: list[str] = []

    def write(rel: str, text: str) -> None:
        path = os.path.join(out_dir, rel)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        written.append(rel)

    for name in LIST_EMISSION_ORDER:
        write(f"cdb/{name}", cdb_texts[name])
    write("cdb/compiled-asset-manifest.json", canonical_json(asset_manifest))
    write("rules/shadowmatrix_rules.xml", rules_xml)
    for rel in sorted(samples):
        write(f"rules/logtest-samples/{rel}", samples[rel])

    checksum_lines = []
    for rel in sorted(written):
        checksum_lines.append(f"{sha256_file(os.path.join(out_dir, rel))}  {rel}\n")
    write("checksums.sha256", "".join(checksum_lines))

    elapsed = time.perf_counter() - t0
    counts_per_list = {name: cdb_texts[name].count("\n") for name in LIST_EMISSION_ORDER}
    report = {
        "adapter": ADAPTER_NAME,
        "adapterVersion": ADAPTER_VERSION,
        "pythonVersion": platform.python_version(),
        "compiledAtUtc": started_utc,
        "compileWallClockSeconds": round(elapsed, 6),
        "schemaBackend": schema_backend,
        "inputs": {
            "plan": {"path": os.path.abspath(plan_path), "sha256": sha256_file(plan_path)},
            "trialManifest": {"path": os.path.abspath(manifest_path), "sha256": sha256_file(manifest_path)},
            "calibrationProfile": {"path": os.path.abspath(profile_path), "sha256": sha256_file(profile_path),
                                    "calibrated": bool(profile["calibrated"]), "calibratedAtUtc": profile["calibratedAtUtc"]},
            "planSchema": {"path": os.path.abspath(plan_schema_path), "sha256": sha256_file(plan_schema_path)},
            "manifestSchema": {"path": os.path.abspath(manifest_schema_path), "sha256": sha256_file(manifest_schema_path)},
        },
        "counts": {
            "techniques": len(plan["techniques"]),
            "bindings": len(entries),
            "rules": len({e["ruleId"] for e in entries}),
            "cdbEntriesPerList": counts_per_list,
            "manifestFamilies": len(manifest["families"]),
            "controlsChecked": len(manifest["families"]),
            "controlsInCdb": 0,
        },
        "ruleIds": sorted({e["ruleId"] for e in entries}),
        "outputs": {rel: sha256_file(os.path.join(out_dir, rel)) for rel in sorted(written)},
        "warnings": warnings,
    }
    if write_report:
        with open(os.path.join(out_dir, "compile-report.json"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(canonical_json(report))
    return report


def check_determinism(plan_path: str, manifest_path: str, profile_path: str, **kw) -> tuple[bool, list[str]]:
    """Compile twice into fresh temp dirs; compare every file hash except compile-report.json."""
    reports = []
    tmp_dirs = []
    try:
        for _ in range(2):
            d = tempfile.mkdtemp(prefix="cptw-")
            tmp_dirs.append(d)
            reports.append(compile_all(plan_path, manifest_path, profile_path, d, write_report=False, **kw))
        a, b = reports[0]["outputs"], reports[1]["outputs"]
        diffs = [rel for rel in sorted(set(a) | set(b)) if a.get(rel) != b.get(rel)]
        return (not diffs), diffs
    finally:
        for d in tmp_dirs:
            shutil.rmtree(d, ignore_errors=True)


# ----------------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=ADAPTER_NAME, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--plan", required=True, help="minimal planner export JSON")
    p.add_argument("--trial-manifest", required=True, help="trial manifest JSON (controls live here only)")
    p.add_argument("--profile", default=DEFAULT_PROFILE, help="calibration profile JSON")
    p.add_argument("--out", required=True, help="output directory (e.g. wazuh-benchmark/config)")
    p.add_argument("--plan-schema", default=DEFAULT_PLAN_SCHEMA)
    p.add_argument("--manifest-schema", default=DEFAULT_MANIFEST_SCHEMA)
    p.add_argument("--schema", action="store_true", help="additionally validate with the jsonschema package if installed")
    p.add_argument("--check-determinism", action="store_true", help="compile twice to temp dirs and compare hashes before writing --out")
    p.add_argument("--version", action="version", version=f"{ADAPTER_NAME} {ADAPTER_VERSION}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    kw = dict(plan_schema_path=args.plan_schema, manifest_schema_path=args.manifest_schema, use_jsonschema=args.schema)
    try:
        if args.check_determinism:
            ok, diffs = check_determinism(args.plan, args.trial_manifest, args.profile, **kw)
            if not ok:
                print("DETERMINISM CHECK FAILED; differing files:", file=sys.stderr)
                for d in diffs:
                    print(f"  {d}", file=sys.stderr)
                return 3
            print("determinism check: PASS (two compiles produced identical hashes)")
        report = compile_all(args.plan, args.trial_manifest, args.profile, args.out, **kw)
    except CompileError as exc:
        print(f"{ADAPTER_NAME}: compile FAILED with {len(exc.errors)} error(s):", file=sys.stderr)
        for e in exc.errors:
            print(f"  - {e}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"{ADAPTER_NAME}: {exc}", file=sys.stderr)
        return 4
    print(f"{ADAPTER_NAME} {ADAPTER_VERSION}: compiled {report['counts']['bindings']} binding(s) into "
          f"{report['counts']['rules']} rule(s); outputs in {os.path.abspath(args.out)}")
    for w in report["warnings"]:
        print(f"  warning: {w}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
