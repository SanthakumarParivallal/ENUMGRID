#!/usr/bin/env python3
"""
run_eval.py: one-command capture-pool-report over a persistent run library.

The single biggest weakness in the evaluation is scale: the discovery numbers
are strong but come from a handful of networks. `benchmark.py` measures one
network and `aggregate_runs.py` pools several, but pooling means hand-juggling a
growing list of JSON filenames every time a new network is measured. This tool
removes that friction so scaling the evaluation is a single command.

It keeps a **run library** (a directory of `benchmark.py` result files plus a
`manifest.json` index) and offers three verbs:

    # Measure a network you are authorised to scan and file the result:
    python evaluation/run_eval.py capture 192.168.1.0/24 --runs 5 --label home

    # See everything captured so far:
    python evaluation/run_eval.py list

    # Pool the whole library into the cross-environment figure + plot:
    python evaluation/run_eval.py report --md pooled.md --plot pooled.png

`capture` runs the product's own benchmark (the same `benchmark.py` the docs
use), so nothing here fabricates a number; an un-measured tool is simply absent.
`report` reuses the pure, unit-tested pooling in `aggregate_runs.py`, so the
statistics live in exactly one place. Only `capture` touches the network, and
only against the target you pass; everything else is offline.

Authorised targets only. The library defaults to `evaluation/results/runs/`
(override with `--lib` or `$ENUMGRID_EVAL_LIB`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import benchmark  # noqa: E402
from aggregate_runs import load_result, normalize_result, pool, render_md, write_plot  # noqa: E402

_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LIB = os.environ.get("ENUMGRID_EVAL_LIB", os.path.join(_HERE, "results", "runs"))
MANIFEST_NAME = "manifest.json"


# --------------------------------------------------------------------------- #
# Library + manifest (pure filesystem helpers)
# --------------------------------------------------------------------------- #
def manifest_path(lib: str) -> str:
    return os.path.join(lib, MANIFEST_NAME)


def load_manifest(lib: str) -> dict:
    """Read the library index, or a fresh empty one if there is none yet."""
    path = manifest_path(lib)
    if not os.path.exists(path):
        return {"runs": []}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"runs": []}
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        return {"runs": []}
    return data


def save_manifest(lib: str, manifest: dict) -> None:
    os.makedirs(lib, exist_ok=True)
    with open(manifest_path(lib), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)


def _slugify(target: str) -> str:
    """A filesystem-safe stem for a target (``10.0.0.0/24`` -> ``10-0-0-0_24``)."""
    slug = re.sub(r"[^A-Za-z0-9]+", "-", target).strip("-")
    return slug or "target"


def _entry_from_result(payload: dict, filename: str, label: str, captured_at: str) -> dict:
    """Build a manifest entry from a benchmark result (pure).

    Records the per-tool recall so `list` can show the library at a glance without
    re-reading every result file."""
    norm = normalize_result(payload)
    recall = {name: round(float(t["recall"]), 3) for name, t in norm.get("tools", {}).items()}
    return {
        "file": filename,
        "target": norm.get("target", payload.get("target", "")),
        "label": label,
        "captured_at": captured_at,
        "tool_recall": recall,
    }


# --------------------------------------------------------------------------- #
# Capture (the only networked verb)
# --------------------------------------------------------------------------- #
def _default_runner(target: str, runs: int, json_path: str) -> int:
    """Run the product's own benchmark and write its result JSON to ``json_path``.

    Delegates to `benchmark.main`, the exact path the docs document, so the
    captured numbers are the product's own."""
    argv = [target, "--runs", str(runs), "--json", json_path]
    return benchmark.main(argv)


def capture(
    target: str,
    runs: int = 3,
    lib: str = DEFAULT_LIB,
    label: str = "",
    runner=None,
    now=None,
) -> dict:
    """Measure ``target`` and file the result in the library; returns the entry.

    ``runner`` is injectable so the capture flow is testable without a network;
    it is resolved at call time (default ``_default_runner``) so a stubbed runner
    reaches the CLI path too.
    """
    if runner is None:
        runner = _default_runner
    os.makedirs(lib, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    captured_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    filename = f"{_slugify(target)}_{stamp}.json"
    json_path = os.path.join(lib, filename)

    rc = runner(target, runs, json_path)
    if rc != 0 or not os.path.exists(json_path):
        raise RuntimeError(f"benchmark run failed for {target} (exit {rc})")

    with open(json_path, encoding="utf-8") as fh:
        payload = json.load(fh)

    entry = _entry_from_result(payload, filename, label, captured_at)
    manifest = load_manifest(lib)
    manifest["runs"].append(entry)
    save_manifest(lib, manifest)
    return entry


# --------------------------------------------------------------------------- #
# Report (offline: pool the whole library)
# --------------------------------------------------------------------------- #
def list_result_files(lib: str) -> list[str]:
    """Absolute paths of every captured result file in the library, in order."""
    manifest = load_manifest(lib)
    files = [os.path.join(lib, r["file"]) for r in manifest["runs"] if r.get("file")]
    return [f for f in files if os.path.exists(f)]


def build_report(lib: str, timestamp: str | None = None, plot: str | None = None) -> tuple[dict, str]:
    """Pool every captured run into the cross-environment figure (pure except plot).

    Returns ``(pooled, markdown)``. Raises ``ValueError`` if the library is empty,
    so the CLI can print a helpful message instead of an empty table.
    """
    files = list_result_files(lib)
    if not files:
        raise ValueError("no captured runs in the library yet (run `capture` first)")
    environments = [load_result(p) for p in files]
    pooled = pool(environments)
    stamp = timestamp or time.strftime("%Y-%m-%d %H:%M:%S")
    md = render_md(pooled, stamp)
    if plot:
        saved = write_plot(pooled, plot)
        md += f"\n\n{'![pooled](' + plot + ')' if saved else '_(plot skipped: matplotlib not installed)_'}"
    return pooled, md


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _cmd_capture(args) -> int:
    entry = capture(args.target, runs=args.runs, lib=args.lib, label=args.label)
    recall = ", ".join(f"{k} {v:.2f}" for k, v in entry["tool_recall"].items()) or "(no tools)"
    print(f"captured {entry['target']} -> {entry['file']}  [recall: {recall}]")
    return 0


def _cmd_list(args) -> int:
    manifest = load_manifest(args.lib)
    runs = manifest["runs"]
    if not runs:
        print(f"no captured runs in {args.lib} yet.")
        return 0
    print(f"{len(runs)} captured run(s) in {args.lib}:")
    for r in runs:
        recall = ", ".join(f"{k} {v:.2f}" for k, v in (r.get("tool_recall") or {}).items())
        label = f" ({r['label']})" if r.get("label") else ""
        print(f"  {r.get('captured_at', '?'):19s}  {r.get('target', '?'):20s}{label}  {recall}")
    return 0


def _cmd_report(args) -> int:
    try:
        _pooled, md = build_report(args.lib, plot=args.plot)
    except ValueError as exc:
        print(str(exc))
        return 1
    print("\n" + md + "\n")
    if args.md:
        with open(args.md, "a", encoding="utf-8") as fh:
            fh.write(md + "\n\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Capture, pool and report EnumGrid discovery benchmarks")
    ap.add_argument("--lib", default=DEFAULT_LIB, help="run-library directory (default: evaluation/results/runs)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    cap = sub.add_parser("capture", help="measure one authorised network and file the result")
    cap.add_argument("target", help="CIDR or host you are AUTHORISED to scan")
    cap.add_argument("--runs", type=int, default=3, help="repeat count for mean +/- CI (default 3)")
    cap.add_argument("--label", default="", help="a short name for this environment (e.g. home, office)")
    cap.set_defaults(func=_cmd_capture)

    lst = sub.add_parser("list", help="list every captured run in the library")
    lst.set_defaults(func=_cmd_list)

    rep = sub.add_parser("report", help="pool the whole library into one figure")
    rep.add_argument("--md", metavar="FILE", help="append the markdown table to this path")
    rep.add_argument("--plot", metavar="PNG", help="write a pooled-recall bar chart (needs matplotlib)")
    rep.set_defaults(func=_cmd_report)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
