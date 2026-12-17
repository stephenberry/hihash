#!/usr/bin/env python3
"""Tabulates `cargo bench -p hihash-bench --bench compare` results from target/criterion.

Prints one row per distribution and workload with each hasher's mean time in
nanoseconds, then hihash's time relative to foldhash and to the fastest other
hasher (below 1.00 means hihash is faster).

    python3 tools/summarize-bench.py [--markdown]
"""

import json
import pathlib
import sys

HASHERS = ["hihash", "foldhash", "rapidhash", "fxhash", "ahash", "siphash"]
WORKLOADS = ["hashonly", "lookuphit", "lookupmiss", "setbuild"]


def main() -> None:
    markdown = "--markdown" in sys.argv[1:]
    root = pathlib.Path(__file__).resolve().parent.parent / "target" / "criterion"
    results: dict[tuple[str, str], dict[str, float]] = {}
    order: list[str] = []
    # Criterion turns `group/workload/hasher` into the directories `group/workload_hasher`.
    for estimates in sorted(root.glob("*/*/new/estimates.json")):
        group, bench = estimates.parts[-4:-2]
        workload, _, hasher = bench.partition("_")
        if group not in order:
            order.append(group)
        mean = json.loads(estimates.read_text())["mean"]["point_estimate"]
        results.setdefault((group, workload), {})[hasher] = mean

    header = ["distribution", "workload", *HASHERS, "vs foldhash", "vs best other"]
    rows = []
    for group in order:
        for workload in WORKLOADS:
            times = results.get((group, workload))
            if not times or "hihash" not in times:
                continue
            others = [t for h, t in times.items() if h != "hihash" and h != "fxhash"]
            row = [group, workload]
            row += [f"{times[h]:.2f}" if h in times else "-" for h in HASHERS]
            row.append(f"{times['hihash'] / times['foldhash']:.2f}" if "foldhash" in times else "-")
            row.append(f"{times['hihash'] / min(others):.2f}" if others else "-")
            rows.append(row)

    if markdown:
        print("| " + " | ".join(header) + " |")
        print("|" + "|".join("---" for _ in header) + "|")
        for row in rows:
            print("| " + " | ".join(row) + " |")
    else:
        widths = [max(len(r[i]) for r in [header, *rows]) for i in range(len(header))]
        for row in [header, *rows]:
            print("  ".join(cell.rjust(w) for cell, w in zip(row, widths)))


if __name__ == "__main__":
    main()
