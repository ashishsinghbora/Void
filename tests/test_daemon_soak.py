"""
tests/test_daemon_soak.py - Fast PR smoke test for daemon soak harness (Issue #12).
"""

import asyncio
import csv
import json

from benchmarks.soak_test import export_report, run_soak_test


def test_soak_smoke_and_report_exports(tmp_path):
    report = asyncio.run(
        run_soak_test(
            duration_seconds=0.8,
            cycle_interval_seconds=0.02,
            sample_interval_seconds=0.2,
            stall_threshold_seconds=5.0,
            cache_capacity=32,
            max_cycles=12,
        )
    )
    assert report["passed"] is True
    assert report["cycles"] >= 10
    assert report["db_integrity_ok"] is True
    assert report["error_count"] == 0
    assert report["stalls_detected"] == 0
    assert report["network_recoveries"] == report["network_failures_simulated"]
    assert len(report["samples"]) >= 2

    json_path = tmp_path / "soak.json"
    export_report(report, str(json_path), fmt="json")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["passed"] is True

    csv_path = tmp_path / "soak.csv"
    export_report(report, str(csv_path), fmt="csv")
    with open(csv_path, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(report["samples"])
    assert "rss_mb" in rows[0]
    assert "db_integrity_ok" in rows[0]
