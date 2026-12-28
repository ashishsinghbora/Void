"""
tests/test_memory_benchmark.py - CI-safe memory growth regression tests (Issue #11).
"""

from benchmarks.memory_benchmark import BenchmarkThresholds, run_memory_benchmark


def test_memory_benchmark_report_schema_and_bounds():
    report = run_memory_benchmark(
        warmup_iterations=5,
        measured_iterations=25,
        cache_capacity=64,
        thresholds=BenchmarkThresholds(
            max_heap_growth_mb=12.0,
            max_rss_growth_mb=32.0,
            max_object_growth=8000,
            max_cache_size=64,
        ),
    )
    assert report["passed"] is True, f"Memory benchmark exceeded threshold: {report['failures']}"
    assert report["growth"]["cache_size"] <= 64
    assert "rss_kb" in report["baseline"]
    assert "heap_current_bytes" in report["after"]
    assert "object_growth" in report["growth"]


def test_memory_benchmark_flags_threshold_violation():
    report = run_memory_benchmark(
        warmup_iterations=2,
        measured_iterations=5,
        cache_capacity=16,
        thresholds=BenchmarkThresholds(
            max_heap_growth_mb=-1.0,
            max_rss_growth_mb=100.0,
            max_object_growth=100000,
            max_cache_size=16,
        ),
    )
    assert report["passed"] is False
    assert any("heap_growth_mb" in f for f in report["failures"])
