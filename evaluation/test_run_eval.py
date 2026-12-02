"""test_run_eval.py: the capture-pool-report orchestrator (no network, no Docker).

`capture` is driven with an injected fake runner that writes a canned
`benchmark.py`-shaped result, so the library/manifest/report logic is exercised
end to end without ever touching the network.
"""

from __future__ import annotations

import json
import os

import pytest
import run_eval


# --------------------------------------------------------------------------- #
# Canned benchmark-result payloads (both accepted shapes)
# --------------------------------------------------------------------------- #
def _multirun_payload(target: str, enum_recall: float, nmap_recall: float) -> dict:
    def cell(mean):
        return {"mean": mean, "ci95": 0.0, "n": 3}

    def tool(recall):
        return {
            "available": True,
            "recall": cell(recall),
            "precision": cell(1.0),
            "time": cell(1.5),
            "hosts": cell(10),
            "runs": 3,
        }

    return {
        "target": target,
        "multirun": {
            "reference": "union",
            "tools": {"enumgrid": tool(enum_recall), "nmap-sn": tool(nmap_recall)},
        },
    }


def _fake_runner(payload: dict):
    """A runner that writes ``payload`` to the requested path and succeeds."""

    def run(target, runs, json_path):
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        return 0

    return run


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #
def test_slugify_makes_a_safe_stem():
    assert run_eval._slugify("10.0.0.0/24") == "10-0-0-0-24"
    assert run_eval._slugify("192.168.1.5") == "192-168-1-5"
    assert run_eval._slugify("///") == "target"


def test_load_manifest_absent_is_empty(tmp_path):
    assert run_eval.load_manifest(str(tmp_path)) == {"runs": []}


def test_load_manifest_corrupt_is_empty(tmp_path):
    lib = str(tmp_path)
    with open(run_eval.manifest_path(lib), "w", encoding="utf-8") as fh:
        fh.write("{ not json")
    assert run_eval.load_manifest(lib) == {"runs": []}


def test_load_manifest_wrong_shape_is_empty(tmp_path):
    lib = str(tmp_path)
    with open(run_eval.manifest_path(lib), "w", encoding="utf-8") as fh:
        json.dump({"runs": "nope"}, fh)
    assert run_eval.load_manifest(lib) == {"runs": []}


def test_entry_from_result_summarises_recall():
    payload = _multirun_payload("10.0.0.0/24", 0.98, 0.27)
    entry = run_eval._entry_from_result(payload, "f.json", "home", "2026-11-22 00:00:00")
    assert entry["target"] == "10.0.0.0/24"
    assert entry["label"] == "home"
    assert entry["tool_recall"] == {"enumgrid": 0.98, "nmap-sn": 0.27}


# --------------------------------------------------------------------------- #
# Capture
# --------------------------------------------------------------------------- #
def test_capture_files_result_and_updates_manifest(tmp_path):
    lib = str(tmp_path / "runs")
    payload = _multirun_payload("10.0.0.0/24", 0.98, 0.27)
    entry = run_eval.capture(
        "10.0.0.0/24", runs=5, lib=lib, label="home", runner=_fake_runner(payload), now=0
    )
    # Result file written into the library.
    assert os.path.exists(os.path.join(lib, entry["file"]))
    # Manifest updated with exactly one run.
    manifest = run_eval.load_manifest(lib)
    assert len(manifest["runs"]) == 1
    assert manifest["runs"][0]["target"] == "10.0.0.0/24"
    assert manifest["runs"][0]["tool_recall"]["enumgrid"] == 0.98


def test_capture_appends_across_calls(tmp_path):
    lib = str(tmp_path / "runs")
    run_eval.capture("10.0.0.0/24", lib=lib, runner=_fake_runner(_multirun_payload("10.0.0.0/24", 0.9, 0.3)), now=0)
    run_eval.capture("192.168.1.0/24", lib=lib, runner=_fake_runner(_multirun_payload("192.168.1.0/24", 0.95, 0.1)), now=100)
    assert len(run_eval.load_manifest(lib)["runs"]) == 2


def test_capture_raises_when_runner_fails(tmp_path):
    lib = str(tmp_path / "runs")

    def failing(target, runs, json_path):
        return 1

    with pytest.raises(RuntimeError):
        run_eval.capture("10.0.0.0/24", lib=lib, runner=failing)


def test_capture_raises_when_no_file_written(tmp_path):
    lib = str(tmp_path / "runs")

    def silent(target, runs, json_path):
        return 0  # claims success but writes nothing

    with pytest.raises(RuntimeError):
        run_eval.capture("10.0.0.0/24", lib=lib, runner=silent)


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def test_build_report_empty_library_raises(tmp_path):
    with pytest.raises(ValueError):
        run_eval.build_report(str(tmp_path))


def test_build_report_pools_captured_runs(tmp_path):
    lib = str(tmp_path / "runs")
    run_eval.capture("10.0.0.0/24", lib=lib, runner=_fake_runner(_multirun_payload("10.0.0.0/24", 1.0, 0.3)), now=0)
    run_eval.capture("192.168.1.0/24", lib=lib, runner=_fake_runner(_multirun_payload("192.168.1.0/24", 0.9, 0.1)), now=100)
    pooled, md = run_eval.build_report(lib, timestamp="2026-11-22 00:00:00")
    assert pooled["n_environments"] == 2
    # EnumGrid's pooled recall is the macro-average of 1.0 and 0.9.
    assert pooled["tools"]["enumgrid"]["recall"]["mean"] == pytest.approx(0.95)
    assert "Cross-environment discovery: 2 network(s)" in md


def test_list_result_files_skips_missing(tmp_path):
    lib = str(tmp_path / "runs")
    run_eval.capture("10.0.0.0/24", lib=lib, runner=_fake_runner(_multirun_payload("10.0.0.0/24", 1.0, 0.3)), now=0)
    # Point the manifest at a file that is not there.
    manifest = run_eval.load_manifest(lib)
    manifest["runs"].append({"file": "ghost.json", "target": "x"})
    run_eval.save_manifest(lib, manifest)
    assert len(run_eval.list_result_files(lib)) == 1


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def test_cli_capture_list_report(tmp_path, monkeypatch, capsys):
    lib = str(tmp_path / "runs")
    payload = _multirun_payload("10.0.0.0/24", 0.98, 0.27)
    # Make the CLI's capture use the fake runner.
    monkeypatch.setattr(run_eval, "_default_runner", _fake_runner(payload))

    assert run_eval.main(["--lib", lib, "capture", "10.0.0.0/24", "--runs", "2", "--label", "home"]) == 0
    assert "captured 10.0.0.0/24" in capsys.readouterr().out

    assert run_eval.main(["--lib", lib, "list"]) == 0
    assert "10.0.0.0/24" in capsys.readouterr().out

    assert run_eval.main(["--lib", lib, "report"]) == 0
    assert "Cross-environment discovery" in capsys.readouterr().out


def test_cli_list_empty(tmp_path, capsys):
    assert run_eval.main(["--lib", str(tmp_path), "list"]) == 0
    assert "no captured runs" in capsys.readouterr().out


def test_cli_report_empty_returns_error(tmp_path, capsys):
    assert run_eval.main(["--lib", str(tmp_path), "report"]) == 1
    assert "no captured runs" in capsys.readouterr().out
