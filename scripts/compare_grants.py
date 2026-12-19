#!/usr/bin/env python3
"""Serial Scheme A Grant ablation. stdout is aggregate-only CSV, never a raw Lab log."""
import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

LAUNCHER = Path(__file__).resolve().with_name("run_lab_e2e.sh")
BACKENDS = {"g": "scheme-a-local", "e": "scheme-a-evm-local"}
CELLS = "TABCD"
# Payload bytes, pacing ms, grant bytes, risk window, vouchers, denomination.
MAIN = (65536, 0, 33600, 7200, 40, 120000)
SUITES = {
    "m": MAIN, "v": MAIN,
    "l": (131072, 35, 48000, 14400, 50, 180000),
    "x": (98304, *MAIN[1:]),
    "u": (14900, *MAIN[1:]),
}
DIRECTION = ("rounds", "grants", "prepared", "activated", "ready_hits", "prepare_us",
             "activate_us", "renew_us", "waits", "wait_us", "overlap_bytes", "expired_standby",
             "min_lead_bytes", "max_lead_bytes", "cap_hits", "no_vouchers", "failures")
HEADER = ("suite backend cell sample exit status payload_B body_B headers_us total_us Mbps "
          "forward_B reverse_B paid_wire_B grant_drops meter_drops "
          "first_http_us during_http online_paid paid refund reserve peak_locked final_locked "
          "unused_grants unused_prepaid not_activated expired_unpaid unpaid_B replay_delta errors").split()
HEADER += [d + "_" + k for d in ("f", "r") for k in DIRECTION]


def order(n, cells):
    for i in range(n):
        for j, offset in enumerate((0, 1, 4, 2, 3)):
            cell = CELLS[(i + offset) % 5]
            if cell in cells:
                for backend in ("ge" if (i + j) % 2 == 0 else "eg"):
                    yield backend, cell, i + 1


def launch(folder, suite, backend, cell):
    folder.mkdir(mode=0o700)
    args = ["--profile", BACKENDS[backend], "--run-root", str(folder), "--padding-mode", "fixed",
            "--run-once", "--mode", "control" if cell == "T" else "stream"]
    if cell in "CD":
        args += ["--double-buffer"]
    if cell in "BD":
        args += ["--reverse-cap", "half"]
    for field, value, default in zip(("bytes", "pace-ms", "grant", "window", "vouchers", "denom"),
                                     SUITES[suite], MAIN):
        if value != default:
            args += ["--stream-" + field, str(value)]
    with (folder / "log").open("xb") as log:
        proc = subprocess.run(["unshare", "-Urnm", "bash", "-ec",
                               'ip link set lo up; exec bash "$@"', "--", str(LAUNCHER), *args],
                              stdout=log, stderr=subprocess.STDOUT)
    (folder / "rc").write_text(str(proc.returncode))


def number(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid unsigned counter")
    return value


def extract(folder, suite, backend, cell, i):
    row = dict(suite=suite, backend=backend, cell=cell, sample=i, status="missing")
    try:
        row["exit"] = int((folder / "rc").read_text())
        report, = folder.glob("dvpn-lab-*/report.json")
        doc = json.loads(report.read_text())
        checks = {c["id"]: c for c in doc["checks"]}
        s = doc["summary"]
        cfg = s["transfer"]
        expected = SUITES[suite]
        if (doc["profile"] != BACKENDS[backend] or doc["padding_mode"] != "fixed"
                or cfg["mode"] != ("control" if cell == "T" else "stream")
                or cfg["double_buffer"] != (cell in "CD")
                or cfg.get("reverse_cap") != (None if cell == "T" else "half" if cell in "BD" else "third")
                or tuple(cfg[k] for k in ("payload_bytes", "pace_ms", "grant_bytes", "window_bytes",
                                          "vouchers", "denomination")) != expected
                or cfg["budget"] != expected[4] * expected[5] or cfg["grace_sec"] != 4
                or cfg["ttl_sec"] != (12 if backend == "g" else 300)):
            raise ValueError("sample configuration changed")
        row["payload_B"] = expected[0]
        n, b, a = (s.get(k, {}) for k in ("network", "background", "renewal"))
        hops = list(n.get("relays", s.get("relay_drops", {})).values())
        if a and len(hops) == 3:
            for name in ("grant_drops", "meter_drops"):
                row[name] = number(a[name]) + sum(number(h[name]) for h in hops)
        if a:
            for d, key in (("f", "forward"), ("r", "reverse")):
                for field in DIRECTION:
                    row[d + "_" + field] = number(a[key][field])
                for field in ("wait_us", "waits"):
                    row[d + "_" + field] += sum(number(h.get(key + "_" + field, 0)) for h in hops)
            row["not_activated"] = sum(row[d + "_prepared"] - row[d + "_activated"] for d in ("f", "r"))
        if b:
            for k in ("online_paid", "paid", "expired_unpaid", "errors"):
                row[k] = number(b[k])
            row["unpaid_B"] = number(b["unpaid_bytes"])
            if b["http_measured"]:
                row["during_http"] = number(b["during_http"])
                if row["during_http"]:
                    row["first_http_us"] = number(b["first_http_us"])
        if n:
            body, us, wire = (number(n[k]) for k in ("body_bytes", "total_us", "paid_wire_bytes"))
            row.update(body_B=body, headers_us=number(n["headers_us"]), total_us=us,
                       Mbps=round(8 * expected[0] / us, 6), paid_wire_B=wire,
                       forward_B=number(n["client_forward_flow_control_bytes"]),
                       reverse_B=number(a["final_reverse_wire_bytes"]),
                       unused_grants=number(n["unused_renewals"]), unused_prepaid=number(n["unused_prepaid"]))
        if "T6" in checks and checks["T6"]["passed"] and "replay_delta=0" in checks["T6"]["detail"]:
            row["replay_delta"] = 0
        if "conservation" in s:
            c = s["conservation"]
            row.update(refund=number(c["accounts_total"]), reserve=number(c["issuer_reserve"]),
                       peak_locked=number(c["peak_grant_locked"]), final_locked=number(c["grant_locked_total"]))
        if row["exit"] or doc["passed"] is not True or any(not c["passed"] for c in checks.values()):
            row["status"] = "failed"
            for k in ("T1", "T2-VOUCHER", "T3", "T4", "T5", "T5-STREAM", "T9", "T6", "T10", "T11-AUDIT"):
                if k in checks and not checks[k]["passed"]:
                    row["status"] = k
                    break
            return row
        if (not {"T4", "T5-STREAM", "T6", "T9", "T10", "T11-AUDIT"} <= checks.keys()
                or not 0 < row["headers_us"] <= us or body != expected[0] + 34 or n["payload_bytes"] != expected[0]
                or len(hops) != 3 or wire != 2 * row["forward_B"] + 3 * row["reverse_B"]
                or row["grant_drops"] or row["meter_drops"] or row["replay_delta"]
                or row["paid"] != wire * 3 or row["paid"] != c["relay_balance_total"]
                or row["paid"] + row["refund"] + row["reserve"] != cfg["budget"]
                or not c["conserved"] or row["final_locked"] or row["unpaid_B"] or row["expired_unpaid"]
                or row["not_activated"] > row["unused_grants"] or row["not_activated"] < 0
                or row["unused_prepaid"] != row["unused_grants"] * expected[5]):
            raise ValueError("inconsistent counters")
        row["status"] = "pass"
    except (KeyError, ValueError, TypeError, OSError, ZeroDivisionError, AttributeError):
        row["status"] = "incomplete"
    return row


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--suite", choices=SUITES, default="m", help="m main, v repeat, l paced, x larger, u standby")
    ap.add_argument("--samples", type=int, help="independent runs per backend and cell, default 5 for m, else 1")
    ap.add_argument("--cells", default=CELLS)
    ap.add_argument("--read", type=Path, help="only summarize the specified previous suite directory")
    args = ap.parse_args()
    samples = args.samples if args.samples is not None else (5 if args.suite == "m" else 1)
    if not args.cells or set(args.cells) - set(CELLS) or samples < 1:
        ap.error("use positive samples and cells from TABCD")
    root = args.read or Path(tempfile.mkdtemp(prefix="db.", dir=os.environ.get("DVPN_LAB_ROOT", "/tmp")))
    print("Private samples", root, file=sys.stderr)
    writer = csv.DictWriter(sys.stdout, HEADER, lineterminator="\n")
    writer.writeheader()
    failed = False
    for backend, cell, i in order(samples, args.cells):
        folder = root / f"{args.suite}{backend}{cell}{i}"
        if not args.read:
            launch(folder, args.suite, backend, cell)
        row = extract(folder, args.suite, backend, cell, i)
        writer.writerow(row)
        sys.stdout.flush()
        failed |= row["status"] != "pass"
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())

