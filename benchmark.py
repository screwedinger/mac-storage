#!/usr/bin/env python3
"""Alternate two scanner engines, compare accounting, and report measured timings.
No reports are written unless --json is explicitly supplied.
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path
from audit import DEFAULT_ROOT


def accounting_signature(report):
    def size(x):
        return tuple(x[k] for k in ("allocated_bytes", "logical_bytes", "entries"))
    def groups(rows, key):
        return sorted((r[key], size(r)) for r in rows)
    return {
        "summary": report["summary"],
        "categories": groups(report["categories"], "category"),
        "root_groups": groups(report["root_groups"], "path"),
        "dependencies": groups(report["dependency_types"], "category"),
        "cleanup": groups(report["cleanup"]["summary"], "category"),
        "applications": sorted((a["name"], size(a), groups(a["components"], "component"))
                               for a in report["applications"]),
        "errors": report["errors"]["counts"],
        "scope": {k: report["scope"][k] for k in ("excluded_entries", "cross_device_skips")},
        "rankings": report["rankings"],
        "tree": report["tree"],
    }


def compare_accounting(a, b):
    x, y = accounting_signature(a), accounting_signature(b)
    return [key for key in x if x[key] != y[key]]


def run_one(engine, args):
    cmd = [sys.executable, str(Path(__file__).resolve().with_name("audit.py")),
           "--engine", engine, "--root", args.root, "--profile", args.profile,
           "--progress", "0", "--json", "-"]
    for item in args.include:
        cmd += ["--include", item]
    if args.model_details:
        cmd += ["--model-details"]
    started = time.monotonic()
    # Captured JSON contains paths; kept in process memory only.
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    elapsed = time.monotonic() - started
    if result.returncode:
        raise RuntimeError(f"{engine} scan failed ({result.returncode}).\n{result.stderr.strip()}")
    report = json.loads(result.stdout)
    p = report["performance"]
    if p.get("engine") != engine:
        raise RuntimeError("Requested and reported engine differ.")
    row = {"engine": engine, "scan_seconds": p["scan_seconds"], "wall_seconds": round(elapsed, 4),
           "entries_per_second": p["entries_per_second"], "peak_rss_bytes": p["peak_rss_bytes"],
           "user_cpu_seconds": p["user_cpu_seconds"], "system_cpu_seconds": p["system_cpu_seconds"],
           "native_batches": p.get("native_batches", 0), "entries": report["summary"]["encountered_entries"],
           "errors": report["summary"]["error_count"]}
    print(f"  {engine:6} {row['scan_seconds']:8.3f}s scan  {row['wall_seconds']:8.3f}s wall  "
          f"{row['entries_per_second']:,.0f} entries/s  {row['peak_rss_bytes']/2**20:.1f} MiB peak RSS",
          file=sys.stderr, flush=True)
    return row, report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", default=DEFAULT_ROOT)
    p.add_argument("--profile", choices=["full", "cleanup", "developer", "custom"], default="full")
    p.add_argument("--include", action="append", default=[])
    p.add_argument("--model-details", action="store_true")
    p.add_argument("--runs", type=int, default=2, help="pairs of interleaved runs (1–10)")
    p.add_argument("--json", metavar="PATH", help="new output file; no personal paths")
    args = p.parse_args()
    if not 1 <= args.runs <= 10:
        p.error("--runs must be between 1 and 10")
    if args.json and os.path.lexists(args.json):
        p.error("Benchmark destination already exists")
    rows, pairs = [], []
    for i in range(args.runs):
        print(f"Pair {i+1}/{args.runs}", file=sys.stderr, flush=True)
        order = ("python", "native") if i % 2 == 0 else ("native", "python")
        scans = {}
        for engine in order:
            row, scans[engine] = run_one(engine, args)
            rows.append(row)
        mismatch = compare_accounting(scans["python"], scans["native"])
        pairs.append({"pair": i+1, "accounting_matches": not mismatch,
                      "different_fields": mismatch})
        print("  Accounting:", "match" if not mismatch else "DIFFERS: " + ", ".join(mismatch),
              file=sys.stderr, flush=True)
    medians = {engine: {key: statistics.median(row[key] for row in rows if row["engine"] == engine)
                        for key in ("scan_seconds", "wall_seconds", "entries_per_second",
                                    "peak_rss_bytes", "user_cpu_seconds", "system_cpu_seconds")}
               for engine in ("python", "native")}
    ratio = medians["python"]["scan_seconds"] / max(medians["native"]["scan_seconds"], 1e-9)
    matches = all(pair["accounting_matches"] for pair in pairs)
    report = {"benchmark_version": 1, "runs": rows, "pairs": pairs, "medians": medians,
              "native_vs_python_speed_ratio": round(ratio, 3), "all_accounting_matches": matches,
              "note": "Same requested scope does not ensure identical live data, permissions, or cache state."}
    print(f"\nMedian traversal: Python {medians['python']['scan_seconds']:.3f}s; "
          f"C-backed {medians['native']['scan_seconds']:.3f}s")
    print(f"Measured Python/native time ratio: {ratio:.3f}x")
    print("Accounting:", "all pairs match" if matches else "different: do not infer equivalent speed/correctness")
    if args.json:
        with open(args.json, "x", encoding="utf-8") as f:
            json.dump(report, f, indent=2, allow_nan=False); f.write("\n")
    return 0 if matches else 3


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        print("Benchmark failed:", exc, file=sys.stderr)
        sys.exit(1)
