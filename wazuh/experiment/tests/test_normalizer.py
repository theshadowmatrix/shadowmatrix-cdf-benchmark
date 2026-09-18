"""Unit tests for the sensor-side PostgreSQL jsonlog normalizer.

Run: python -m unittest discover -s wazuh-benchmark/experiment/tests -v
"""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
NORMALIZER_PATH = HERE.parents[1] / "lab" / "linux-sensor" / "tools" / "postgres-jsonlog-normalizer.py"

_spec = importlib.util.spec_from_file_location("postgres_jsonlog_normalizer", NORMALIZER_PATH)
normalizer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(normalizer)  # type: ignore[union-attr]


def silent_logger():
    return normalizer.Logger(None)


class RenameTests(unittest.TestCase):
    def test_renames_top_level_timestamp_preserving_value(self):
        obj = {"timestamp": "2026-09-11 00:41:57.780 UTC", "dbname": "decoy_finance_ledger",
               "message": "connection received"}
        out, count = normalizer.rename_timestamp(obj, silent_logger(), "test")
        self.assertEqual(count, 1)
        self.assertNotIn("timestamp", out)
        self.assertEqual(out["postgresql_timestamp"], "2026-09-11 00:41:57.780 UTC")
        self.assertEqual(out["dbname"], "decoy_finance_ledger")
        self.assertEqual(out["message"], "connection received")

    def test_renames_nested_timestamp(self):
        obj = {"a": {"timestamp": "x"}, "b": [{"timestamp": "y"}]}
        out, count = normalizer.rename_timestamp(obj, silent_logger(), "test")
        self.assertEqual(count, 2)
        self.assertNotIn("timestamp", out["a"])
        self.assertEqual(out["a"]["postgresql_timestamp"], "x")
        self.assertEqual(out["b"][0]["postgresql_timestamp"], "y")

    def test_collision_drops_timestamp(self):
        obj = {"timestamp": "a", "postgresql_timestamp": "b"}
        out, count = normalizer.rename_timestamp(obj, silent_logger(), "test")
        self.assertEqual(count, 1)
        self.assertNotIn("timestamp", out)
        self.assertEqual(out["postgresql_timestamp"], "b")

    def test_no_timestamp_is_unchanged(self):
        obj = {"dbname": "x"}
        out, count = normalizer.rename_timestamp(obj, silent_logger(), "test")
        self.assertEqual(count, 0)
        self.assertEqual(out, obj)


class NormalizeFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.src = self.dir / "postgresql-2026-09-11_000000.json"
        self.out = self.dir / "events.jsonl"
        self.out.touch()
        self.log = silent_logger()

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, entry, stats):
        with self.out.open("a", encoding="utf-8") as fh:
            return normalizer.normalize_file(self.src, entry, fh, self.log, stats)

    def _read_out(self):
        return [json.loads(line) for line in self.out.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_only_complete_records_are_emitted(self):
        self.src.write_bytes(b'{"timestamp":"t","dbname":"d"}')      # no newline yet
        entry, stats = {"inode": None, "offset": 0}, {"parseFailures": 0, "recordsWithoutTimestamp": 0, "emitted": 0}
        self.assertEqual(self._run(entry, stats), 0)
        self.assertEqual(entry["offset"], 0)                          # partial line held
        with self.src.open("ab") as fh:
            fh.write(b"\n")
        self.assertEqual(self._run(entry, stats), 1)
        recs = self._read_out()
        self.assertEqual(recs[0]["postgresql_timestamp"], "t")
        self.assertNotIn("timestamp", recs[0])

    def test_offset_recovery_no_duplicates(self):
        self.src.write_text('{"timestamp":"t1","dbname":"d"}\n', encoding="utf-8")
        entry, stats = {"inode": None, "offset": 0}, {"parseFailures": 0, "recordsWithoutTimestamp": 0, "emitted": 0}
        self.assertEqual(self._run(entry, stats), 1)
        self.assertEqual(self._run(entry, stats), 0)                  # nothing new
        with self.src.open("a", encoding="utf-8") as fh:
            fh.write('{"timestamp":"t2","dbname":"d"}\n')
        self.assertEqual(self._run(entry, stats), 1)
        self.assertEqual(len(self._read_out()), 2)

    def test_rotation_new_inode_reads_from_zero(self):
        self.src.write_text('{"timestamp":"old"}\n', encoding="utf-8")
        entry = {"inode": None, "offset": 0}
        stats = {"parseFailures": 0, "recordsWithoutTimestamp": 0, "emitted": 0}
        self._run(entry, stats)
        old_inode = entry["inode"]
        # Simulate PostgreSQL rotation: replace the path with a new inode.
        rotated = self.dir / "postgresql-2026-09-12_000000.json"
        rotated.write_text('{"timestamp":"new"}\n', encoding="utf-8")
        os.replace(rotated, self.src)
        self.assertNotEqual(self.src.stat().st_ino, old_inode)
        self.assertEqual(self._run(entry, stats), 1)
        recs = self._read_out()
        self.assertEqual(recs[-1]["postgresql_timestamp"], "new")

    def test_truncation_resets_offset(self):
        self.src.write_text('{"timestamp":"a"}\n{"timestamp":"b"}\n', encoding="utf-8")
        entry = {"inode": None, "offset": 0}
        stats = {"parseFailures": 0, "recordsWithoutTimestamp": 0, "emitted": 0}
        self._run(entry, stats)
        self.src.write_text('{"timestamp":"c"}\n', encoding="utf-8")   # truncate in place
        self.assertEqual(self._run(entry, stats), 1)
        self.assertEqual(self._read_out()[-1]["postgresql_timestamp"], "c")

    def test_malformed_json_is_counted_not_emitted(self):
        self.src.write_text('not json at all\n{"timestamp":"ok"}\n', encoding="utf-8")
        entry = {"inode": None, "offset": 0}
        stats = {"parseFailures": 0, "recordsWithoutTimestamp": 0, "emitted": 0}
        self.assertEqual(self._run(entry, stats), 1)
        self.assertEqual(stats["parseFailures"], 1)
        self.assertEqual(len(self._read_out()), 1)

    def test_raw_source_is_preserved(self):
        raw = b'{"timestamp":"2026-09-11 00:41:57.780 UTC","dbname":"decoy_finance_ledger"}\n'
        self.src.write_bytes(raw)
        entry = {"inode": None, "offset": 0}
        stats = {"parseFailures": 0, "recordsWithoutTimestamp": 0, "emitted": 0}
        self._run(entry, stats)
        self.assertEqual(self.src.read_bytes(), raw)                   # original untouched

    def test_output_has_no_top_level_timestamp(self):
        self.src.write_text('{"timestamp":"t","dbname":"d","nested":{"timestamp":"n"}}\n', encoding="utf-8")
        entry = {"inode": None, "offset": 0}
        stats = {"parseFailures": 0, "recordsWithoutTimestamp": 0, "emitted": 0}
        self._run(entry, stats)
        rec = self._read_out()[0]
        self.assertNotIn("timestamp", rec)
        self.assertNotIn("timestamp", rec["nested"])


if __name__ == "__main__":
    unittest.main()
