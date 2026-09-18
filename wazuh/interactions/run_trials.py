#!/usr/bin/env python3
"""ShadowMatrix Planner-to-Wazuh benchmark: interaction trial runner.

Runs ON the sensor VM (hostname ``shadowmatrix-linux-sensor``, 192.168.56.24),
as root or via sudo (W4 modifies files under /opt/shadowmatrix-wazuh-lab/fim).
Never runs against the manager or against any Windows host.

Python 3.12 standard library only.

Behaviour (see CONTRACT.md section 6):

* For each family in manifest order (optionally filtered with --families):
  1. one warm-up trial (positive command, trialId ``Wn-WARMUP``,
     expectedClass ``warmup``), unless --no-warmup;
  2. the per-family trial order derived by
     ``random.Random(f"{seed}-{family}").shuffle(labels)`` where ``labels`` is
     ``["positive"] * n + ["control"] * n`` and ``n`` is
     ``trialsPerClassPerFamily`` (10). The seed string is documented in
     run-manifest.json (``orderDerivation``).
* Each command is executed with ``subprocess.run`` and a 30 s timeout
  (--timeout). stdout bytes are hashed with SHA-256.
* Timestamps are UTC ISO-8601 with millisecond precision and a ``Z`` suffix.
* Alert window: ``windowEndUtc = endedAtUtc + alertWindowSeconds``. The runner
  sleeps until ``windowEndUtc`` before starting the next trial (including after
  the warm-up and after the last trial), so alert windows are per trial and
  never overlap the next interaction. The scorer links alerts to a trial only
  within ``[startedAtUtc, windowEndUtc]``.
* One record per trial is appended to trials.jsonl immediately (flushed), and
  run-manifest.json (seed, derived orders, commands, start/end, uname, python
  version, per-trial diagnostics) is written next to trials.jsonl.
* --dry-run prints the plan and the derived order as JSON without executing
  anything and without writing files.

Exit status of a timed-out command is recorded as 124 (GNU timeout
convention) and ``timedOut`` is set in the run-manifest diagnostics.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import shlex
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Action recorded per family, from CONTRACT.md section 3 (``actions`` column).
# A family entry in the manifest may override this with an ``action`` key.
FAMILY_ACTIONS = {
    "W1": "GetObject",
    "W2": "connect,select",
    "W3": "query",
    "W4": "modified",
    "W5": "read",
}

DEFAULT_TIMEOUT_SECONDS = 30
TIMEOUT_EXIT_STATUS = 124
# Exit status recorded when the command could not be started at all
# (e.g. interpreter or script missing).
SPAWN_FAILURE_EXIT_STATUS = 127

INTERACTIONS_DIR = Path(__file__).resolve().parent


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def fmt_utc(dt: datetime) -> str:
    """UTC ISO-8601 with exactly three fractional digits and a Z suffix."""
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def order_seed_string(seed, family: str) -> str:
    """The exact string passed to random.Random for a family's order."""
    return f"{seed}-{family}"


def derive_order(seed, family: str, trials_per_class: int) -> list[str]:
    """Derive the deterministic positive/control order for one family.

    ``random.Random(f"{seed}-{family}")`` shuffles
    ``["positive"] * n + ["control"] * n`` in place. The family offset is the
    family name appended to the seed, so every family gets an independent but
    reproducible order from the single manifest seed.
    """
    labels = ["positive"] * trials_per_class + ["control"] * trials_per_class
    random.Random(order_seed_string(seed, family)).shuffle(labels)
    return labels


def load_manifest(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    for key in ("seed", "alertWindowSeconds", "families"):
        if key not in manifest:
            raise SystemExit(f"trial manifest missing required key: {key}")
    if not isinstance(manifest["families"], list) or not manifest["families"]:
        raise SystemExit("trial manifest 'families' must be a non-empty list")
    for fam in manifest["families"]:
        for key in ("family", "bindingId", "deception", "control"):
            if key not in fam:
                raise SystemExit(f"family entry missing key {key!r}: {fam}")
        for cls in ("deception", "control"):
            for key in ("value", "command"):
                if key not in fam[cls]:
                    raise SystemExit(f"family {fam['family']} {cls} missing {key!r}")
    return manifest


def select_families(manifest: dict, requested: str | None) -> list[dict]:
    families = manifest["families"]
    if not requested:
        return families
    wanted = [f.strip() for f in requested.split(",") if f.strip()]
    by_name = {f["family"]: f for f in families}
    unknown = [w for w in wanted if w not in by_name]
    if unknown:
        raise SystemExit(f"--families names not in manifest: {unknown}")
    # Preserve manifest order regardless of the order given on the CLI.
    return [f for f in families if f["family"] in wanted]


DEFAULT_SHELL = "bash"


def resolve_command(command: str, base_dir: Path, shell: str = DEFAULT_SHELL) -> list[str]:
    """Turn the manifest command string into an argv list.

    The first token is resolved relative to ``base_dir`` (the interactions/
    directory) when it is a relative path. Shell scripts are invoked through
    ``shell`` (default ``bash``; on the Ubuntu sensor this is /usr/bin/bash)
    so an execute bit is not required. ``--shell`` exists only so the unit
    tests can pin a specific interpreter on a Windows development host.
    """
    argv = shlex.split(command)
    if not argv:
        raise SystemExit(f"empty command: {command!r}")
    first = Path(argv[0])
    if not first.is_absolute() and ("/" in argv[0] or argv[0].endswith(".sh")):
        first = (base_dir / first).resolve()
    argv[0] = str(first)
    if argv[0].endswith(".sh"):
        argv = [shell] + argv
    return argv


def build_plan(manifest: dict, families: list[dict], run_id: str, warmup: bool) -> list[dict]:
    """Return the full list of trials to execute, in execution order."""
    n = int(manifest.get("trialsPerClassPerFamily", 10))
    plan: list[dict] = []
    for fam in families:
        name = fam["family"]
        action = fam.get("action", FAMILY_ACTIONS.get(name, "unknown"))
        if warmup:
            plan.append({
                "runId": run_id, "trialId": f"{name}-WARMUP", "family": name,
                "expectedClass": "warmup", "bindingId": fam["bindingId"],
                "assetValue": fam["deception"]["value"], "action": action,
                "command": fam["deception"]["command"],
            })
        order = derive_order(manifest["seed"], name, n)
        for idx, label in enumerate(order, start=1):
            src = fam["deception"] if label == "positive" else fam["control"]
            plan.append({
                "runId": run_id, "trialId": f"{name}-{idx:03d}", "family": name,
                "expectedClass": label, "bindingId": fam["bindingId"],
                "assetValue": src["value"], "action": action,
                "command": src["command"],
            })
    return plan


def execute(argv: list[str], timeout: int) -> dict:
    """Run one interaction command; return timing, exit status and output."""
    started = utc_now()
    timed_out = False
    spawn_error = None
    stdout = b""
    stderr = b""
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)
        exit_status = proc.returncode
        stdout = proc.stdout or b""
        stderr = proc.stderr or b""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_status = TIMEOUT_EXIT_STATUS
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
    except OSError as exc:
        spawn_error = str(exc)
        exit_status = SPAWN_FAILURE_EXIT_STATUS
    ended = utc_now()
    return {
        "started": started, "ended": ended, "exitStatus": exit_status,
        "stdout": stdout, "stderr": stderr, "timedOut": timed_out,
        "spawnError": spawn_error,
    }


def sleep_until(target: datetime) -> None:
    while True:
        remaining = (target - utc_now()).total_seconds()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 1.0))


def host_uname() -> dict:
    u = platform.uname()
    return {"system": u.system, "node": u.node, "release": u.release,
            "version": u.version, "machine": u.machine}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", required=True, help="inputs/trial-manifest.json")
    ap.add_argument("--run-id", required=True, help="e.g. wazuh-20260910T190000Z")
    ap.add_argument("--out", help="results/measured/<runId>/trials.jsonl (required unless --dry-run)")
    ap.add_argument("--families", help="comma-separated subset, e.g. W1,W2 (default: all, manifest order)")
    wg = ap.add_mutually_exclusive_group()
    wg.add_argument("--warmup", dest="warmup", action="store_true", default=True,
                    help="emit one warm-up trial per family before the measured trials (default)")
    wg.add_argument("--no-warmup", dest="warmup", action="store_false")
    ap.add_argument("--dry-run", action="store_true", help="print plan and derived order; execute nothing")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="per-command timeout in seconds (default 30)")
    ap.add_argument("--families-dir", default=str(INTERACTIONS_DIR),
                    help="directory that relative manifest commands are resolved against (default: this script's directory)")
    ap.add_argument("--shell", default=DEFAULT_SHELL,
                    help="interpreter used for *.sh commands (default bash; tests may pin a path)")
    ap.add_argument("--force", action="store_true", help="allow overwriting an existing --out file")
    ap.add_argument("--no-sleep", action="store_true",
                    help="TESTING ONLY: do not wait out the alert window between trials (never use for measured runs)")
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest)
    manifest = load_manifest(manifest_path)
    families = select_families(manifest, args.families)
    plan = build_plan(manifest, families, args.run_id, args.warmup)
    base_dir = Path(args.families_dir).resolve()
    window_seconds = int(manifest["alertWindowSeconds"])
    trials_per_class = int(manifest.get("trialsPerClassPerFamily", 10))

    derived = {
        f["family"]: {
            "orderSeedString": order_seed_string(manifest["seed"], f["family"]),
            "order": derive_order(manifest["seed"], f["family"], trials_per_class),
            "positiveCommand": f["deception"]["command"],
            "controlCommand": f["control"]["command"],
            "bindingId": f["bindingId"],
        }
        for f in families
    }

    if args.dry_run:
        print(json.dumps({
            "dryRun": True, "runId": args.run_id, "seed": manifest["seed"],
            "orderDerivation": "random.Random(f'{seed}-{family}').shuffle(['positive']*n + ['control']*n)",
            "alertWindowSeconds": window_seconds, "warmup": args.warmup,
            "commandTimeoutSeconds": args.timeout,
            "families": derived,
            "trials": [{k: t[k] for k in ("trialId", "family", "expectedClass", "assetValue", "command")} for t in plan],
            "resolvedCommands": {t["command"]: resolve_command(t["command"], base_dir, args.shell) for t in plan},
        }, indent=2))
        return 0

    if not args.out:
        ap.error("--out is required unless --dry-run")
    out_path = Path(args.out)
    if out_path.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite existing {out_path}; use --force")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    run_manifest_path = out_path.parent / "run-manifest.json"

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("warning: not running as root; W4 file modifications under /opt/shadowmatrix-wazuh-lab/fim may fail", file=sys.stderr)
    for t in plan:
        script = resolve_command(t["command"], base_dir, args.shell)
        path = script[1] if script[0] == args.shell else script[0]
        if not Path(path).exists():
            raise SystemExit(f"interaction script not found: {path} (from command {t['command']!r})")

    run_started = utc_now()
    run_manifest = {
        "runId": args.run_id,
        "manifestPath": str(manifest_path),
        "manifestSha256": sha256_file(manifest_path),
        "planId": manifest.get("planId"),
        "seed": manifest["seed"],
        "orderDerivation": "random.Random(f'{seed}-{family}').shuffle(['positive']*n + ['control']*n); n = trialsPerClassPerFamily",
        "alertWindowSeconds": window_seconds,
        "windowSemantics": "windowEndUtc = endedAtUtc + alertWindowSeconds; the runner sleeps until windowEndUtc before the next trial, so windows never overlap",
        "trialsPerClassPerFamily": trials_per_class,
        "warmup": args.warmup,
        "commandTimeoutSeconds": args.timeout,
        "timeoutExitStatus": TIMEOUT_EXIT_STATUS,
        "shell": args.shell,
        "families": derived,
        "argv": sys.argv,
        "hostUname": host_uname(),
        "pythonVersion": sys.version,
        "effectiveUid": os.geteuid() if hasattr(os, "geteuid") else None,
        "startedAtUtc": fmt_utc(run_started),
        "endedAtUtc": None,
        "trialsPath": str(out_path),
        "trialCount": len(plan),
        "trials": [],
    }

    def write_run_manifest() -> None:
        with run_manifest_path.open("w", encoding="utf-8") as fh:
            json.dump(run_manifest, fh, indent=2)
            fh.write("\n")

    write_run_manifest()
    with out_path.open("w", encoding="utf-8") as out:
        for i, t in enumerate(plan, start=1):
            argv_list = resolve_command(t["command"], base_dir, args.shell)
            print(f"[{i}/{len(plan)}] {t['trialId']} {t['expectedClass']} :: {' '.join(argv_list)}", file=sys.stderr, flush=True)
            res = execute(argv_list, args.timeout)
            window_end = res["ended"] + timedelta(seconds=window_seconds)
            record = {
                "runId": t["runId"],
                "trialId": t["trialId"],
                "family": t["family"],
                "expectedClass": t["expectedClass"],
                "bindingId": t["bindingId"],
                "assetValue": t["assetValue"],
                "action": t["action"],
                "command": t["command"],
                "startedAtUtc": fmt_utc(res["started"]),
                "endedAtUtc": fmt_utc(res["ended"]),
                "exitStatus": res["exitStatus"],
                "stdoutSha256": sha256_bytes(res["stdout"]),
                "windowEndUtc": fmt_utc(window_end),
            }
            out.write(json.dumps(record, separators=(",", ":")) + "\n")
            out.flush()
            os.fsync(out.fileno())
            run_manifest["trials"].append({
                "trialId": t["trialId"],
                "resolvedArgv": argv_list,
                "exitStatus": res["exitStatus"],
                "timedOut": res["timedOut"],
                "spawnError": res["spawnError"],
                "stdout": res["stdout"].decode("utf-8", "replace")[-2000:],
                "stderrTail": res["stderr"].decode("utf-8", "replace")[-2000:],
            })
            write_run_manifest()
            if res["exitStatus"] != 0:
                tail = res["stderr"].decode("utf-8", "replace").strip()[-300:]
                print(f"    exit={res['exitStatus']} timedOut={res['timedOut']} stderr={tail}", file=sys.stderr, flush=True)
            if not args.no_sleep:
                print(f"    waiting alert window until {record['windowEndUtc']}", file=sys.stderr, flush=True)
                sleep_until(window_end)

    run_manifest["endedAtUtc"] = fmt_utc(utc_now())
    run_manifest["trialsSha256"] = sha256_file(out_path)
    write_run_manifest()
    print(f"done: {len(plan)} trials -> {out_path}; run manifest -> {run_manifest_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
