#!/usr/bin/env python3
"""Run independent, local Scheme A samples. Print one JSON object per line."""
import argparse
import json
import os
import statistics
import subprocess
import tempfile
from pathlib import Path

LAUNCHER = Path(__file__).resolve().with_name("run_lab_e2e.sh")


def sample(root, profile, mode, demo):
    # The launcher owns cleanup of its children. Never pipe its raw log into
    # the summary or search a shared directory for a previous successful run.
    folder = Path(tempfile.mkdtemp(dir=root, prefix="s"))
    cmd = ["bash", str(LAUNCHER), "--run-once", "--run-root", str(folder),
           "--profile", profile, "--padding-mode", mode]
    if not demo:
        cmd.append("--measure")
    with (folder / "launcher.log").open("xb") as log:
        rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT).returncode
    result = {"directory": str(folder), "padding": mode, "exit_code": rc, "ok": False}
    try:
        report, = folder.glob("dvpn-lab-*/report.json")
        doc = json.loads(report.read_text())
        if rc or doc["passed"] is not True:
            result["failed_checks"] = [c["id"] for c in doc["checks"] if not c["passed"]]
            return result
        net = doc["summary"]["network"]
        expected = (6400, 9600) if demo else (3072, 20000)
        if (doc["profile"] != profile or doc["padding_mode"] != mode
                or (net["payload_bytes"], net["grant_cap_bytes"]) != expected
                or not 0 < net["headers_us"] <= net["total_us"]
                or len(net["relays"]) != 3 or (not demo and net["renewed_grants"] != 0)):
            raise ValueError("unexpected measurement")
        for field in ("payload_bytes", "body_bytes", "headers_us", "total_us", "grant_cap_bytes",
                      "renewed_grants", "client_forward_flow_control_bytes", "paid_wire_bytes", "paid_amount", "relays"):
            result[field] = net[field]
        result["goodput_mbps"] = round(8 * net["payload_bytes"] / net["total_us"], 4)
        result["paid_bytes_per_payload_byte"] = round(net["paid_wire_bytes"] / net["payload_bytes"], 4)
        result["ok"] = True
    except (OSError, ValueError, KeyError, TypeError, ZeroDivisionError):
        result["error"] = "missing or inconsistent report"
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", choices=("scheme-a-local", "scheme-a-evm-local"), default="scheme-a-local")
    ap.add_argument("--samples", type=int, default=2, help="runs per padding mode")
    ap.add_argument("--demo", action="store_true", help="6400 B with small Grants and renewals")
    ap.add_argument("--run-root", type=Path, help="short parent path for isolated sample directories")
    args = ap.parse_args()
    if args.samples < 1:
        ap.error("--samples must be positive")
    root = args.run_root or Path(os.getenv("DVPN_LAB_ROOT") or tempfile.gettempdir())
    root = root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    modes = ["fixed", "probabilistic"]
    records = {mode: [] for mode in modes}
    for i in range(args.samples):
        for mode in modes:
            row = sample(root, args.profile, mode, args.demo)
            row.update(profile=args.profile, sample=i + 1)
            print(json.dumps(row), flush=True)
            if row["ok"]:
                records[mode].append(row)
        modes.reverse()
    for mode, rows in records.items():
        medians = {key: round(statistics.median(r[key] for r in rows), 5)
                   for key in ("goodput_mbps", "paid_bytes_per_payload_byte", "total_us")} if rows else {}
        print(json.dumps(dict(padding=mode, passed=len(rows), failed=args.samples-len(rows), medians=medians)))
    return int(any(len(rows) < args.samples for rows in records.values()))


if __name__ == "__main__":
    raise SystemExit(main())
