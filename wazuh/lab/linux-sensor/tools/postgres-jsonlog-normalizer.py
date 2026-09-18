#!/usr/bin/env python3
"""ShadowMatrix W2 PostgreSQL jsonlog normalizer (sensor-side).

Why this exists
---------------
PostgreSQL ``jsonlog`` emits a top-level field ``"timestamp": "2026-09-11
00:41:57.780 UTC"``. Wazuh's JSON decoder places it at ``data.timestamp`` in
``alerts.json``, and the Wazuh index template maps ``data.timestamp`` as a
``date``. That PostgreSQL string is not a parseable date, so every W2
document is rejected by the indexer and never reaches the dashboard.

This service reads the ORIGINAL PostgreSQL jsonlog (kept unchanged for
provenance), renames only the conflicting top-level key ``timestamp`` to
``postgresql_timestamp`` (value preserved byte-for-byte), preserves every
other field, and appends one compact JSON object per line to a dedicated
normalized file. The Wazuh agent monitors ONLY the normalized file.

Design (CONTRACT section 6 amendment; handoff section 4):

* complete JSON records only: a line is emitted only once its terminating
  newline has been read; a trailing partial line is held until the next poll;
* explicit inode/offset state so a restart neither replays nor skips records;
* files already present at first start are tailed from their current end
  (historical pre-fix records are never replayed); files that appear later
  (rotation) are read from offset 0;
* parse failures are counted and logged, never emitted;
* no nested key named ``timestamp`` survives in the output;
* runs as a least-privileged systemd service (root only because the
  PostgreSQL container writes its logs as uid 70 with mode 0644; the tool
  itself needs no privileges).

Python 3.12 standard library only. This file is copied to the sensor by
``lab/linux-sensor/provision.sh``.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

SOURCE_FIELD = "timestamp"
RENAMED_FIELD = "postgresql_timestamp"
STATE_VERSION = 1


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Logger:
    """Timestamped stderr logger (captured by journald) with an optional file."""

    def __init__(self, path: str | None = None):
        self._fh = open(path, "a", encoding="utf-8") if path else None

    def __call__(self, msg: str) -> None:
        line = f"[postgres-jsonlog-normalizer {_utc_now()}] {msg}"
        print(line, file=sys.stderr, flush=True)
        if self._fh is not None:
            self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()


def rename_timestamp(obj, log: Logger, context: str) -> tuple[object, int]:
    """Recursively rename every key ``timestamp`` to ``postgresql_timestamp``.

    Returns (new_object, rename_count). The original string value is preserved
    exactly. On a collision (the target key already exists at that level) the
    conflicting ``timestamp`` entry is dropped so that no key named
    ``timestamp`` can survive, and the decision is logged.
    """
    count = 0
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if key == SOURCE_FIELD:
                count += 1
                if RENAMED_FIELD in obj:
                    log(f"{context}: collision: both {SOURCE_FIELD!r} and {RENAMED_FIELD!r} present; "
                        f"dropping {SOURCE_FIELD!r} to keep the normalized object unambiguous")
                    continue
                out[RENAMED_FIELD] = value
            else:
                new_value, sub = rename_timestamp(value, log, context)
                out[key] = new_value
                count += sub
        return out, count
    if isinstance(obj, list):
        out_list = []
        for item in obj:
            new_item, sub = rename_timestamp(item, log, context)
            out_list.append(new_item)
            count += sub
        return out_list, count
    return obj, count


def atomic_write_json(path: Path, doc: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def load_state(path: Path) -> dict:
    if not path.exists():
        return {"version": STATE_VERSION, "files": {}}
    try:
        with path.open("r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"version": STATE_VERSION, "files": {}}
    if not isinstance(doc, dict) or "files" not in doc:
        return {"version": STATE_VERSION, "files": {}}
    return doc


def normalize_file(path: Path, entry: dict, out_fh, log: Logger, stats: dict) -> int:
    """Read new complete records from ``path`` starting at entry['offset'].

    Returns the number of records emitted. Updates entry in place.
    """
    try:
        st = path.stat()
    except FileNotFoundError:
        return 0
    inode = st.st_ino
    offset = int(entry.get("offset", 0))
    if entry.get("inode") not in (None, inode):
        log(f"rotation detected for {path.name}: inode {entry.get('inode')} -> {inode}; reading new file from offset 0")
        entry["inode"] = inode
        entry["offset"] = 0
        offset = 0
    elif entry.get("inode") is None:
        entry["inode"] = inode
    if st.st_size < offset:
        log(f"truncation detected for {path.name}: size {st.st_size} < offset {offset}; resetting to 0")
        offset = 0
    if st.st_size == offset:
        return 0
    try:
        with path.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read()
    except OSError as exc:
        log(f"cannot read {path}: {exc}")
        return 0
    lines = chunk.split(b"\n")
    complete = lines[:-1]          # the final element is a partial line (or b"" when chunk ends with \n)
    consumed = sum(len(line) + 1 for line in complete)
    emitted = 0
    for raw in complete:
        raw = raw.rstrip(b"\r")
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            stats["parseFailures"] += 1
            log(f"parse failure in {path.name} at offset {offset}: {exc}; record skipped")
            continue
        if not isinstance(obj, dict):
            stats["parseFailures"] += 1
            log(f"non-object JSON in {path.name}; record skipped")
            continue
        normalized, renames = rename_timestamp(obj, log, path.name)
        if renames == 0:
            stats["recordsWithoutTimestamp"] += 1
        out_fh.write(json.dumps(normalized, separators=(",", ":"), ensure_ascii=False) + "\n")
        emitted += 1
        stats["emitted"] += 1
    entry["offset"] = offset + consumed
    if emitted:
        out_fh.flush()
        os.fsync(out_fh.fileno())
    return emitted


def run(args) -> int:
    input_dir = Path(args.input_dir)
    output = Path(args.output)
    state_path = Path(args.state)
    log = Logger(args.log_file)
    output.parent.mkdir(parents=True, exist_ok=True)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    if not output.exists():
        output.touch()
    if not input_dir.is_dir():
        log(f"input directory does not exist yet: {input_dir}")

    stop = {"flag": False}

    def _handler(signum, frame):
        stop["flag"] = True
        log(f"signal {signum} received; shutting down cleanly")

    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)

    state = load_state(state_path)
    files: dict[str, dict] = state.setdefault("files", {})
    log(f"starting: input={input_dir} glob={args.glob} output={output} state={state_path} "
        f"poll={args.poll_seconds}s resume={len(files)} tracked file(s)")
    stats = {"emitted": 0, "parseFailures": 0, "recordsWithoutTimestamp": 0, "polls": 0}
    first_scan = True
    out_fh = output.open("a", encoding="utf-8")
    try:
        while not stop["flag"]:
            stats["polls"] += 1
            try:
                candidates = sorted(input_dir.glob(args.glob)) if input_dir.is_dir() else []
            except OSError as exc:
                log(f"glob failed: {exc}")
                candidates = []
            for path in candidates:
                key = str(path)
                entry = files.get(key)
                if entry is None:
                    entry = {"inode": None, "offset": 0}
                    try:
                        size = path.stat().st_size
                    except OSError:
                        continue
                    if first_scan:
                        entry["inode"] = path.stat().st_ino
                        entry["offset"] = size
                        log(f"pre-existing file {path.name}: tailing from end (offset {size}); "
                            f"historical records are not replayed")
                    else:
                        log(f"new file {path.name} appeared after start: reading from offset 0")
                    files[key] = entry
                normalize_file(path, entry, out_fh, log, stats)
            # Persist state and stats every poll so a crash loses at most one poll.
            state["files"] = files
            state["stats"] = stats
            state["updatedAtUtc"] = _utc_now()
            atomic_write_json(state_path, state)
            first_scan = False
            if not stop["flag"]:
                time.sleep(max(0.2, args.poll_seconds))
    finally:
        out_fh.flush()
        out_fh.close()
        state["files"] = files
        state["stats"] = stats
        state["updatedAtUtc"] = _utc_now()
        atomic_write_json(state_path, state)
        log(f"stopped: emitted={stats['emitted']} parseFailures={stats['parseFailures']} "
            f"recordsWithoutTimestamp={stats['recordsWithoutTimestamp']} polls={stats['polls']}")
        log.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--input-dir", default="/opt/shadowmatrix-wazuh-lab/logs/postgres",
                   help="directory containing the original PostgreSQL jsonlog files")
    p.add_argument("--glob", default="postgresql-*.json",
                   help="glob (within --input-dir) selecting the original jsonlog files")
    p.add_argument("--output", default="/opt/shadowmatrix-wazuh-lab/logs/postgres-normalized/events.jsonl",
                   help="normalized JSON Lines output file monitored by the Wazuh agent")
    p.add_argument("--state", default="/opt/shadowmatrix-wazuh-lab/state/postgres-normalizer-state.json",
                   help="inode/offset state file")
    p.add_argument("--log-file", default="/opt/shadowmatrix-wazuh-lab/logs/postgres-normalizer.log",
                   help="append logs here in addition to stderr")
    p.add_argument("--poll-seconds", type=float, default=1.0, help="poll interval (default 1.0)")
    return p


def main(argv: list[str] | None = None) -> int:
    return run(build_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
