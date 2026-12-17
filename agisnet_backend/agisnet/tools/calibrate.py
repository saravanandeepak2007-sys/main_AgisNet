"""Offline calibration report:  python -m agisnet.tools.calibrate --dataset path/to/labelled.jsonl [--out report.json]

Reads ONE local file. No network, no model, no API call. Prints counts and, only when the data is sufficient, metrics.
Never prints message text. Never changes any scoring value: it reports, a person decides.
Exit codes: 0 ok, 2 bad input.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from ..evaluation import DatasetError, build_report, load_dataset, sweep_config
from ..evaluation.report import DEFAULT_MIN_PER_CLASS


def _parse_sweep(spec: str):
    field, _, vals = spec.partition("=")
    try:
        values = [float(v) for v in vals.split(",") if v.strip()]
    except ValueError:
        raise SystemExit("--sweep values must be numbers, e.g. --sweep ml_group_cap_points=10,20,25") from None
    if not field or not values:
        raise SystemExit("--sweep needs FIELD=v1,v2,...")
    return field.strip(), values


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Offline, report-only score calibration. Changes nothing.")
    ap.add_argument("--dataset", required=True, help="labelled JSONL file (see calibration/README.md)")
    ap.add_argument("--out", help="write the JSON report here (never the dataset path)")
    ap.add_argument("--split", choices=("all", "dev", "test"), default="all")
    ap.add_argument("--min-per-class", type=int, default=DEFAULT_MIN_PER_CLASS, help="metrics are withheld below this many examples per class")
    ap.add_argument("--allow-small", action="store_true", help="show metrics on a small file; the report is then stamped as a pipeline check only")
    ap.add_argument("--sweep", help="FIELD=v1,v2,... evaluate one setting at several values (dev data only; reports, never applies)")
    a = ap.parse_args(argv)
    if a.min_per_class < 1:
        print("error: --min-per-class must be at least 1", file=sys.stderr)
        return 2
    try:
        examples, digest = load_dataset(a.dataset)
        report = build_report(examples, dataset_sha256=digest, min_per_class=a.min_per_class, allow_small=a.allow_small, split=a.split)
        if a.sweep:
            field, values = _parse_sweep(a.sweep)
            report["sweep"] = sweep_config(examples, field, values, min_per_class=a.min_per_class, allow_small=a.allow_small)
    except (DatasetError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)                    # DatasetError carries a line number and field, never content
        return 2
    if a.out:
        out = Path(a.out)
        if out.resolve() == Path(a.dataset).resolve():
            print("error: --out must not be the dataset file", file=sys.stderr)
            return 2
        out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    d = report["dataset"]
    print(f"status: {report['status']}")
    print(f"examples: {d['n']} (malicious {d['malicious']}, benign {d['benign']}); config sha256 {report['scoring_config']['sha256'][:12]}")
    if report["metrics"] is None:
        print("metrics withheld: " + "; ".join(report["sufficiency"]["reasons"]))
    else:
        m = report["metrics"]["medium_or_higher"]
        print(f"at Medium or higher: tp={m['tp']} fp={m['fp']} tn={m['tn']} fn={m['fn']} (recall/precision with 95% intervals are in the report)")
    print("report only: nothing was changed or recommended")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
