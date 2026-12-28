"""
benchmarks/memory_benchmark.py - Reproducible Memory Growth & Leak Detection Benchmark (Issue #11).

Measures RSS, Python heap (tracemalloc), tracked object counts, and bounded cache
growth across warmup + repeated workload rounds covering:
- Telegram message simulation (rate limiter + session manager + safe_send_message mock)
- Agent workloads (AutonomousReActAgent heuristic routing)
- Tool execution (ToolRegistry simulated hardware calls)
- SQLite transactions (ConversationRepository + ExecutionLogRepository)
- Event-bus publish/subscribe cycles
- BoundedLRUCache operations
- ModelManager metadata/catalog inspection
"""

import argparse
import gc
import json
import os
import resource
import sys
import tempfile
import time
import tracemalloc
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

from agents.react_agent import AutonomousReActAgent
from core.event_bus import EventBus
from core.lru_cache import BoundedLRUCache
from core.model_manager import ModelManager
from security.rate_limiter import SessionTimeoutManager, TokenBucketRateLimiter
from storage.repository import ConversationRepository, ExecutionLogRepository
from storage.sqlite_db import SQLiteDatabase
from telegram.utils.safe_telegram import safe_send_message
from tools.registry import global_tool_registry


@dataclass
class MemorySnapshot:
    phase: str
    rss_kb: int
    heap_current_bytes: int
    heap_peak_bytes: int
    object_count: int
    cache_size: int
    timestamp: float


@dataclass
class BenchmarkThresholds:
    max_heap_growth_mb: float = 8.0
    max_rss_growth_mb: float = 24.0
    max_object_growth: int = 5000
    max_cache_size: int = 256


def _get_rss_kb() -> int:
    # Prefer /proc/self/status VmRSS on Linux/Termux (current RSS, not historical peak)
    if os.path.exists("/proc/self/status"):
        try:
            with open("/proc/self/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1])
        except Exception:
            pass
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # macOS reports bytes, Linux reports KiB
    return int(usage.ru_maxrss // 1024 if sys.platform == "darwin" else usage.ru_maxrss)


def _snapshot(phase: str, cache: BoundedLRUCache) -> MemorySnapshot:
    gc.collect()
    current, peak = tracemalloc.get_traced_memory()
    return MemorySnapshot(
        phase=phase,
        rss_kb=_get_rss_kb(),
        heap_current_bytes=current,
        heap_peak_bytes=peak,
        object_count=len(gc.get_objects()),
        cache_size=len(cache),
        timestamp=time.time(),
    )


def _run_workload_iteration(
    iteration: int,
    agent: AutonomousReActAgent,
    convo_repo: ConversationRepository,
    log_repo: ExecutionLogRepository,
    bus: EventBus,
    cache: BoundedLRUCache,
    limiter: TokenBucketRateLimiter,
    sessions: SessionTimeoutManager,
    model_mgr: ModelManager,
    mock_bot: MagicMock,
) -> None:
    user_id = f"bench_user_{iteration % 50}"
    # 1. Telegram message simulation
    limiter.allow_request(user_id)
    sessions.touch_session(user_id)
    safe_send_message(mock_bot, 1001, f"Bench msg {iteration}")
    if iteration % 20 == 0:
        limiter.prune_stale(max_idle_seconds=0.0)

    # 2. Event-bus publish/subscribe cycle
    q = bus.subscribe(max_depth=16)
    bus.publish("bench_event", {"iter": iteration})
    try:
        q.get_nowait()
    except Exception:
        pass
    bus.unsubscribe(q)

    # 3. Cache churn (must remain strictly bounded)
    cache.put(f"key_{iteration}", {"payload": "x" * 64, "iter": iteration})
    cache.get(f"key_{max(0, iteration - 1)}")

    # 4. SQLite transactions
    convo_repo.add_message("bench_session", "user", f"query {iteration}")
    log_repo.log_step("bench_session", iteration, "get_battery_status", {"i": iteration}, "ok", "COMPLETED", 1.0)

    # 5. Tool execution
    global_tool_registry.execute("get_battery_status")

    # 6. Agent workload (heuristic path, zero network/LLM dependency)
    agent.run(f"check battery {iteration}", session_id="bench_session")

    # 7. Model catalog inspection
    model_mgr.list_available_models()
    model_mgr.get_active_model_name()


def run_memory_benchmark(
    warmup_iterations: int = 10,
    measured_iterations: int = 60,
    cache_capacity: int = 256,
    thresholds: Optional[BenchmarkThresholds] = None,
) -> Dict[str, Any]:
    """Executes warmup + repeated workloads and returns machine-readable report."""
    limits = thresholds or BenchmarkThresholds(max_cache_size=cache_capacity)

    started_tracing_here = not tracemalloc.is_tracing()
    if started_tracing_here:
        tracemalloc.start()

    try:
        with tempfile.TemporaryDirectory(prefix="void_mem_bench_") as tmpdir:
            db = SQLiteDatabase(db_path=os.path.join(tmpdir, "bench.db"))
            convo_repo = ConversationRepository(db=db)
            log_repo = ExecutionLogRepository(db=db)
            agent = AutonomousReActAgent()
            agent._llm_agent = None
            agent._convo_repo = convo_repo
            agent._log_repo = log_repo

            bus = EventBus()
            cache = BoundedLRUCache(capacity=cache_capacity)
            limiter = TokenBucketRateLimiter(rate_per_second=100.0, capacity=100)
            sessions = SessionTimeoutManager(timeout_seconds=60)
            model_mgr = ModelManager(models_dir=os.path.join(tmpdir, "models"))
            mock_bot = MagicMock()

            for i in range(warmup_iterations):
                _run_workload_iteration(
                    i, agent, convo_repo, log_repo, bus, cache, limiter, sessions, model_mgr, mock_bot
                )

            baseline = _snapshot("baseline", cache)

            for i in range(warmup_iterations, warmup_iterations + measured_iterations):
                _run_workload_iteration(
                    i, agent, convo_repo, log_repo, bus, cache, limiter, sessions, model_mgr, mock_bot
                )

            after = _snapshot("after", cache)
            db.close()

        heap_growth_mb = (after.heap_current_bytes - baseline.heap_current_bytes) / (1024.0 * 1024.0)
        rss_growth_mb = (after.rss_kb - baseline.rss_kb) / 1024.0
        object_growth = after.object_count - baseline.object_count

        failures: List[str] = []
        if heap_growth_mb > limits.max_heap_growth_mb:
            failures.append(f"heap_growth_mb={heap_growth_mb:.2f} > {limits.max_heap_growth_mb:.2f}")
        if rss_growth_mb > limits.max_rss_growth_mb:
            failures.append(f"rss_growth_mb={rss_growth_mb:.2f} > {limits.max_rss_growth_mb:.2f}")
        if object_growth > limits.max_object_growth:
            failures.append(f"object_growth={object_growth} > {limits.max_object_growth}")
        if after.cache_size > limits.max_cache_size:
            failures.append(f"cache_size={after.cache_size} > {limits.max_cache_size}")

        return {
            "passed": len(failures) == 0,
            "config": {
                "warmup_iterations": warmup_iterations,
                "measured_iterations": measured_iterations,
                "cache_capacity": cache_capacity,
            },
            "baseline": asdict(baseline),
            "after": asdict(after),
            "growth": {
                "heap_growth_mb": round(heap_growth_mb, 4),
                "rss_growth_mb": round(rss_growth_mb, 4),
                "object_growth": object_growth,
                "cache_size": after.cache_size,
            },
            "thresholds": asdict(limits),
            "failures": failures,
        }
    finally:
        if started_tracing_here:
            tracemalloc.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description="Void reproducible memory growth benchmark")
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--iterations", type=int, default=60)
    parser.add_argument("--cache-capacity", type=int, default=256)
    parser.add_argument("--max-heap-growth-mb", type=float, default=8.0)
    parser.add_argument("--max-rss-growth-mb", type=float, default=24.0)
    parser.add_argument("--max-object-growth", type=int, default=5000)
    parser.add_argument("--output", type=str, default=None, help="Optional JSON output path")
    args = parser.parse_args()

    thresholds = BenchmarkThresholds(
        max_heap_growth_mb=args.max_heap_growth_mb,
        max_rss_growth_mb=args.max_rss_growth_mb,
        max_object_growth=args.max_object_growth,
        max_cache_size=args.cache_capacity,
    )
    report = run_memory_benchmark(
        warmup_iterations=args.warmup,
        measured_iterations=args.iterations,
        cache_capacity=args.cache_capacity,
        thresholds=thresholds,
    )
    encoded = json.dumps(report, indent=2)
    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(encoded + "\n")
    print(encoded)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
